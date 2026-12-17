//! Judges with stake: a Bitcoin bond that an equivocating judge
//! loses without anyone's cooperation (2026-12-17).
//!
//! The guarded vault v2 ([`crate::guarded`]) declares one custodial
//! place: the settlement escrow, where five of seven guards act
//! alone. This module is the Ethereum-style answer that Bitcoin can
//! actually enforce today, stated no wider than it is: only a judge
//! with money bonded may judge, and a judge who signs two
//! conflicting duty statements in one slot hands the whole world
//! the key that slashes the bond. Primitives are Taproot, Schnorr
//! and CLTV, all active on Bitcoin; no covenant, no new opcode, no
//! smart contract.
//!
//! # Keys, and why there are three
//!
//! * `S`, the stake key: owns the bond, withdraws it at expiry, and
//!   pre-signs the other judges' slashing transactions.
//! * `D`, the duty key: the EOTS identity below. It is deliberately
//!   NOT the guard key and NOT a FROST share
//!   ([`BondTerms::check_key_separation`] enforces the guard-set
//!   half), so extracting it hands an attacker a slashing key for
//!   one bond and nothing else -- no vault leaf, no escrow leaf, no
//!   price attestation.
//! * The guard key stays where v2 put it and never appears here.
//!
//! # The bond output
//!
//! Taproot, NUMS internal key (no key path), two leaves:
//!
//! * Slash: `<D> CHECKSIGVERIFY <O1> CHECKSIG <O2> CHECKSIGADD ...
//!   <O6> CHECKSIGADD <5> GREATERTHANOREQUAL`, where `O1..O6` are
//!   the six OTHER judges' stake keys. At bonding -- before the
//!   funding transaction is even broadcast, since a segwit txid and
//!   therefore the bond outpoint are known once the transaction is
//!   built -- at least five of the six pre-sign THE slashing
//!   transaction: bond to a fixed compensation script plus a P2A
//!   anchor, minus a declared fee. The signatures are published
//!   with the bond record and verified before the judge is eligible
//!   ([`check_eligible`]), so slashing later needs nobody live,
//!   nobody honest and nobody's permission: the extracted `D` is
//!   the only missing signature, and the anchor lets whoever
//!   presents the proof CPFP a fee that went stale since bonding.
//! * Expiry: `<registry_root> DROP <term_end> CLTV DROP <S>
//!   CHECKSIG`. Duties end at `duty_end`, at least one challenge
//!   window (minimum seven days, enforced) before `term_end`, so
//!   equivocation evidence has time to land before the judge can
//!   walk away with the money.
//!
//! The registry root inside the expiry leaf is load-bearing, not
//! decoration. The bond scriptPubKey commits the whole tree, so the
//! nonce commitments registered at bonding cannot be swapped under
//! the same bond: without it a judge could show commitment set A to
//! one verifier and set B to another, equivocate under two different
//! nonces, and extract nothing. Which bond is a judge's canonical
//! bond is still a set-pinning question, exactly as the guard set
//! is in v2; what the root removes is equivocation about the
//! commitments of a pinned bond.
//!
//! Threshold properties, exactly:
//!
//! * The judge knows `D`, so he can always complete the pre-signed
//!   slashing transaction -- to its fixed destination. He cannot
//!   redirect it: the five pre-signatures commit outputs, amounts
//!   and locktime, and a redirected transaction carries five invalid
//!   non-empty signatures, which BIP-342 rejects outright.
//! * No coalition of five can spend a bond arbitrarily. Five without
//!   the owner lack `D`; five with the owner hold `D` plus only four
//!   of the six other keys, and the leaf wants five others. Six
//!   judges (owner plus five) can live-sign anything: the bond
//!   restrains individuals and the v2-sized coalition, not a
//!   six-of-seven supermajority, and nothing here claims otherwise.
//! * The compensation script is supplied by the caller and MUST NOT
//!   be spendable by the coalition being deterred. Paying slashed
//!   bonds into the same five-of-seven escrow the guards control
//!   would be circular: five colluding judges could self-slash a
//!   member's bond into the escrow and pay it back to themselves,
//!   making the bond worthless against exactly the coalition that
//!   matters. A burn, or an escrow under different custody, does
//!   not have this hole; script cannot check who controls an
//!   arbitrary scriptPubKey, so this is a deployment rule, named
//!   here rather than hidden.
//! * No presenter bounty. A fixed transaction cannot pay an unknown
//!   presenter: an anyone-can-spend bounty output is claimable by
//!   the miner who confirms it, so it would buy no reliable
//!   watchtower. The anchor covers fee-bumping; the incentive to
//!   present is the victims' and the other judges', as in the
//!   Lightning watchtower assumption v2 already names.
//!
//! # EOTS duties
//!
//! Extractable one-time Schnorr. A duty slot is one epoch and one
//! kind ([`DutyKind`]), and every kind is epoch-GLOBAL -- one price
//! proposal per epoch, one acceptance, one checkpoint -- because a
//! pre-registered nonce can only guard a decision that is unique in
//! its slot. Per-vault duties do not fit: unknown vaults cannot be
//! pre-registered, and a freely chosen slot index would let a judge
//! sign conflicting statements about one vault under two indices.
//! At bonding the judge registers one nonce commitment `R` per slot
//! (unique `R` per slot, enforced: a reused nonce across slots is
//! extraction across slots). A statement is `s = k + e*d` with `e`
//! a tagged hash of bond root, `R`, `D`, slot and message; verifiers
//! reject any statement whose `R` is not the registered commitment
//! for that slot. Two different messages in one slot give anyone
//! `d = (s1-s2)/(e1-e2)` ([`extract_duty_secret`]); the same message
//! twice is the identical signature and gives nothing.
//!
//! Parity: `D` and `R` are x-only, so both secrets are normalised to
//! even-Y before signing, and extraction returns the even-Y secret
//! -- which is exactly the key BIP-340 signing wants, so the
//! extracted key signs the slash leaf directly. If the judge's
//! original secret had odd Y, the extracted bytes are its negation,
//! same x-only key.
//!
//! Operational hazards, declared: an honest judge must NEVER sign a
//! second, different statement in a slot -- not a correction, not a
//! retry after a crash, not from a backup signer. [`DutySigner`]
//! refuses in-process and returns the identical statement for an
//! identical message, but durable single-signer state is the
//! operator's job. A nonce secret plus one statement also reveals
//! `D` (`d = (s-k)/e`), so nonce secrets are as sensitive as `D`
//! itself and are erased after use. Fresh `D` per term.
//!
//! # Honest limits -- what this does NOT do
//!
//! * Direct on-chain escrow theft by five of seven is publicly
//!   detectable but NOT automatically slashable by this
//!   construction. Bitcoin script cannot see the theft transaction,
//!   and a thief signing the escrow leaf uses a fresh nonce under
//!   his guard key, so no EOTS extraction occurs. Slashing that act
//!   needs a fraud-proof / dispute layer that can adjudicate "this
//!   spend violated the rules" (a BitVM-style conjecture, not a
//!   deployed primitive) or a smart-contract tribunal elsewhere.
//!   What the bond does today is make conflicting signed duty
//!   statements -- two prices, two checkpoints, the paper trail a
//!   theft usually needs to look legitimate -- objectively and
//!   permissionlessly punishable, and put priced skin behind every
//!   seat. It is deterrence with one automatic trigger, not a
//!   general court.
//! * A wrong price is not provable, only equivocation is. A judge
//!   who consistently signs one false price per epoch extracts
//!   nothing; median/consensus rules and removal are the answer
//!   there, not this module.
//! * Silence is not slashed here. A judge who signs nothing keeps
//!   the bond until expiry; liveness is a selection and payment
//!   problem.
//! * The challenge window is a race boundary, not a wall: after
//!   `term_end` both leaves are valid and an equivocator will try to
//!   withdraw first. Evidence revealed after the window, or a
//!   slashing transaction nobody broadcasts in time, loses. Somebody
//!   must watch; that assumption is named, as in v2.
//! * Bond size versus escrow value is economics, not cryptography:
//!   a bond smaller than the gain from equivocating deters nobody.
//!   [`check_eligible`] takes the required amount from the caller
//!   and invents no number.
//!
//! Regtest/signet only. No mainnet, no real BTC, no token.

use bitcoin::blockdata::opcodes::all::*;
use bitcoin::blockdata::script::Builder;
use bitcoin::key::UntweakedPublicKey;
use bitcoin::taproot::{LeafVersion, TaprootBuilder};
use bitcoin::{absolute::LockTime, transaction::Version};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut};
use musig2::secp::{MaybeScalar, Point, Scalar};
use secp256k1::{Secp256k1, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};

use crate::guarded::{
    anchor_script, nums_internal_key, sign_plain, sighash_v2, GuardSet, GuardedOutput,
    ANCHOR_SATS,
};
use crate::terms::P2TR_DUST_SATS;
use crate::tx::TxError;

/// Judges other than the bond owner (seven seats, as in v2).
pub const OTHER_JUDGES: usize = 6;
/// Other judges whose signatures the slash leaf requires. Five of
/// six, so the owner plus any four allies -- a v2-sized stealing
/// coalition -- still cannot live-sign the bond.
pub const SLASH_THRESHOLD: i64 = 5;
/// Shortest challenge window a bond may declare between the end of
/// duties and expiry. A week to see evidence, extract, CPFP and
/// confirm, against fee spikes and weekends.
pub const MIN_CHALLENGE_WINDOW_SECONDS: u64 = 7 * 86_400;

fn err(s: impl Into<String>) -> TxError {
    TxError::InvalidTransaction(s.into())
}
fn kerr(s: impl Into<String>) -> TxError {
    TxError::InvalidKeys(s.into())
}

// ----------------------------------------------------------------- EOTS

/// Duty kinds. Every kind is unique per epoch by construction; see
/// the module docs for why per-vault duties are not EOTS duties.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DutyKind {
    /// The judge's one price proposal for the epoch.
    PriceProposal,
    /// Acceptance of the epoch's one consensus price.
    PriceAcceptance,
    /// Hash of the epoch's one canonical settlement checkpoint
    /// (distributions made, escrow balances). Two checkpoints for
    /// one epoch is the conflicting-paper-trail case; the checkpoint
    /// does not cryptographically bind the escrow leaf, and the
    /// module docs do not claim it does.
    EpochCheckpoint,
}

impl DutyKind {
    pub const ALL: [DutyKind; 3] = [
        DutyKind::PriceProposal,
        DutyKind::PriceAcceptance,
        DutyKind::EpochCheckpoint,
    ];
    pub fn code(self) -> u8 {
        match self {
            DutyKind::PriceProposal => 0,
            DutyKind::PriceAcceptance => 1,
            DutyKind::EpochCheckpoint => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DutySlot {
    pub epoch: u64,
    pub kind: DutyKind,
}

/// One pre-registered nonce commitment: the x-only `R` a slot's
/// statement must carry, registered at bonding and committed by the
/// bond's registry root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceCommitment {
    pub slot: DutySlot,
    pub r_xonly: [u8; 32],
}

/// A signed duty statement. `message` is the statement bytes the
/// caller defines (a price, a checkpoint hash, ...); the challenge
/// length-prefixes it and binds root, keys and slot around it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DutyStatement {
    pub bond_root: [u8; 32],
    pub slot: DutySlot,
    pub message: Vec<u8>,
    pub r_xonly: [u8; 32],
    pub s: [u8; 32],
}

/// Even-Y normalisation: the secret BIP-340 means by an x-only key.
fn even_y(sk: &SecretKey) -> Scalar {
    let d: Scalar = (*sk).into();
    if d.base_point_mul().has_even_y() { d } else { -d }
}

pub fn xonly_of_secret(sk: &SecretKey) -> [u8; 32] {
    let d: Scalar = (*sk).into();
    d.base_point_mul().serialize_xonly()
}

/// The commitment a nonce secret registers for a slot.
pub fn duty_commitment(nonce_secret: &SecretKey, slot: DutySlot) -> NonceCommitment {
    NonceCommitment { slot, r_xonly: xonly_of_secret(nonce_secret) }
}

/// Commitment-set rules: one slot once, one nonce once (a nonce
/// reused across slots extracts across slots), no `R` equal to `D`
/// (`s = d*(1+e)` would leak `D` in a single honest statement),
/// every `R` a curve point.
pub fn validate_commitments(
    duty_xonly: &[u8; 32],
    commitments: &[NonceCommitment],
) -> Result<(), TxError> {
    if commitments.is_empty() {
        return Err(kerr("a bond with no duty commitments judges nothing"));
    }
    for (i, c) in commitments.iter().enumerate() {
        Point::lift_x(c.r_xonly).map_err(|_| kerr("nonce commitment is not a curve point"))?;
        if &c.r_xonly == duty_xonly {
            return Err(kerr("nonce commitment equals the duty key"));
        }
        for o in &commitments[..i] {
            if o.slot == c.slot {
                return Err(kerr("two commitments for one duty slot"));
            }
            if o.r_xonly == c.r_xonly {
                return Err(kerr("one nonce registered for two slots"));
            }
        }
    }
    Ok(())
}

/// `SHA256(domain || D || count || sorted (epoch, kind, R))`. This
/// root sits inside the bond's expiry leaf, so the bond scriptPubKey
/// itself commits the registered nonces.
pub fn commitments_root(
    duty_xonly: &[u8; 32],
    commitments: &[NonceCommitment],
) -> Result<[u8; 32], TxError> {
    validate_commitments(duty_xonly, commitments)?;
    let mut sorted = commitments.to_vec();
    sorted.sort_by_key(|c| c.slot);
    let mut h = Sha256::new();
    h.update(b"SATD-JUDGE-BOND-REGISTRY-v1");
    h.update(duty_xonly);
    h.update((sorted.len() as u64).to_be_bytes());
    for c in &sorted {
        h.update(c.slot.epoch.to_be_bytes());
        h.update([c.slot.kind.code()]);
        h.update(c.r_xonly);
    }
    Ok(h.finalize().into())
}

/// `e = tagged_hash(root, R, D, slot, len(message), message) mod n`,
/// BIP-340 tagged-hash construction. Binding the bond root keeps a
/// statement from replaying across bonds or terms.
fn challenge(
    bond_root: &[u8; 32],
    duty_xonly: &[u8; 32],
    slot: DutySlot,
    r_xonly: &[u8; 32],
    message: &[u8],
) -> MaybeScalar {
    let tag_hash = Sha256::digest(b"SATD-EOTS-v1");
    let mut h = Sha256::new();
    h.update(tag_hash);
    h.update(tag_hash);
    h.update(bond_root);
    h.update(r_xonly);
    h.update(duty_xonly);
    h.update(slot.epoch.to_be_bytes());
    h.update([slot.kind.code()]);
    h.update((message.len() as u64).to_be_bytes());
    h.update(message);
    MaybeScalar::reduce_from(&h.finalize().into())
}

/// Raw EOTS signing, with NO equivocation guard: calling this twice
/// in one slot with different messages publishes the duty secret.
/// Production signing goes through [`DutySigner`]; this exists for
/// the signer, tests and the regtest rehearsal of a cheating judge.
pub fn sign_duty_unchecked(
    bond_root: [u8; 32],
    duty_secret: &SecretKey,
    nonce_secret: &SecretKey,
    slot: DutySlot,
    message: &[u8],
) -> Result<DutyStatement, TxError> {
    let (d, k) = (even_y(duty_secret), even_y(nonce_secret));
    let r_xonly = k.base_point_mul().serialize_xonly();
    let duty_xonly = d.base_point_mul().serialize_xonly();
    let e = challenge(&bond_root, &duty_xonly, slot, &r_xonly, message);
    if e.is_zero() {
        return Err(kerr("zero EOTS challenge; refusing to sign"));
    }
    Ok(DutyStatement {
        bond_root,
        slot,
        message: message.to_vec(),
        r_xonly,
        s: (k + e * d).serialize(),
    })
}

/// Verify a statement against the REGISTERED commitment for its
/// slot. A statement under any other nonce is refused before the
/// equation is even checked: that refusal is what forces a cheating
/// judge onto the one nonce that extracts him.
pub fn verify_duty_statement(
    bond_root: &[u8; 32],
    duty_xonly: &[u8; 32],
    registered: &NonceCommitment,
    st: &DutyStatement,
) -> Result<(), TxError> {
    if &st.bond_root != bond_root || st.slot != registered.slot {
        return Err(err("statement is for another bond or slot"));
    }
    if st.r_xonly != registered.r_xonly {
        return Err(err("statement nonce is not the registered commitment"));
    }
    let s = MaybeScalar::from_slice(&st.s).map_err(|_| kerr("statement scalar out of range"))?;
    let e = challenge(bond_root, duty_xonly, st.slot, &st.r_xonly, &st.message);
    if e.is_zero() {
        return Err(err("zero EOTS challenge"));
    }
    let r = Point::lift_x(st.r_xonly).map_err(|_| kerr("R is not a curve point"))?;
    let d = Point::lift_x(*duty_xonly).map_err(|_| kerr("duty key is not a curve point"))?;
    if s.base_point_mul() == r + d * e {
        Ok(())
    } else {
        Err(err("duty statement does not verify"))
    }
}

/// `a^(n-2) mod n` by square-and-multiply. The secp crate's inverse
/// is behind a feature this crate does not enable, and the only
/// values inverted here are differences of PUBLIC challenges, so a
/// variable-time exponentiation leaks nothing secret.
fn scalar_inverse(a: Scalar) -> Scalar {
    const N_MINUS_2: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C,
        0xD0, 0x36, 0x41, 0x3F,
    ];
    let mut result = Scalar::one();
    for byte in N_MINUS_2 {
        for i in (0..8).rev() {
            result = result * result;
            if (byte >> i) & 1 == 1 {
                result = result * a;
            }
        }
    }
    result
}

/// The punishment primitive: two valid, different statements in one
/// slot yield the even-Y duty secret, ready to sign the slash leaf
/// as a plain BIP-340 key. Identical messages, different slots and
/// invalid statements yield an error, never a key.
pub fn extract_duty_secret(
    bond_root: &[u8; 32],
    duty_xonly: &[u8; 32],
    registered: &NonceCommitment,
    a: &DutyStatement,
    b: &DutyStatement,
) -> Result<SecretKey, TxError> {
    verify_duty_statement(bond_root, duty_xonly, registered, a)?;
    verify_duty_statement(bond_root, duty_xonly, registered, b)?;
    if a.message == b.message {
        return Err(err("same message twice is not equivocation"));
    }
    let e = |st: &DutyStatement| {
        challenge(bond_root, duty_xonly, st.slot, &st.r_xonly, &st.message)
    };
    let de = (e(a) - e(b))
        .into_option()
        .ok_or_else(|| err("distinct messages, equal challenges: no extraction"))?;
    let ds = MaybeScalar::from_slice(&a.s).expect("verified")
        - MaybeScalar::from_slice(&b.s).expect("verified");
    let d = (ds * scalar_inverse(de))
        .into_option()
        .ok_or_else(|| err("extraction produced the zero secret"))?;
    // Never hand back a key that is not provably the duty key.
    if d.base_point_mul().serialize_xonly() != *duty_xonly
        || !d.base_point_mul().has_even_y()
    {
        return Err(err("extracted secret is not the duty key"));
    }
    SecretKey::from_slice(&d.serialize()).map_err(|_| kerr("extracted secret invalid"))
}

/// The off-chain objective proof, whole: anyone holding this can
/// re-verify it and slash, no tribunal vote involved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivocationProof {
    pub bond_root: [u8; 32],
    pub duty_xonly: [u8; 32],
    pub commitment: NonceCommitment,
    pub first: DutyStatement,
    pub second: DutyStatement,
}

/// Verify a fraud proof; on success the extracted duty secret is the
/// verdict and the executioner in one.
pub fn verify_equivocation(proof: &EquivocationProof) -> Result<SecretKey, TxError> {
    extract_duty_secret(
        &proof.bond_root,
        &proof.duty_xonly,
        &proof.commitment,
        &proof.first,
        &proof.second,
    )
}

/// The honest signer's safety rail: one message per slot, ever, in
/// this process. Re-asking for the same message returns the
/// identical statement; a different message is refused, because
/// signing it would publish the duty secret. Durable state across
/// crashes and a single signer instance remain the operator's duty.
pub struct DutySigner {
    bond_root: [u8; 32],
    duty_secret: SecretKey,
    nonces: Vec<(DutySlot, SecretKey)>,
    signed: Vec<DutyStatement>,
}

impl DutySigner {
    pub fn new(
        bond_root: [u8; 32],
        duty_secret: SecretKey,
        nonces: Vec<(DutySlot, SecretKey)>,
    ) -> Self {
        DutySigner { bond_root, duty_secret, nonces, signed: Vec::new() }
    }
    pub fn commitments(&self) -> Vec<NonceCommitment> {
        self.nonces.iter().map(|(slot, k)| duty_commitment(k, *slot)).collect()
    }
    pub fn sign(&mut self, slot: DutySlot, message: &[u8]) -> Result<DutyStatement, TxError> {
        if let Some(prev) = self.signed.iter().find(|s| s.slot == slot) {
            return if prev.message == message {
                Ok(prev.clone())
            } else {
                Err(err("slot already signed with a different message: refusing to equivocate"))
            };
        }
        let nonce = self
            .nonces
            .iter()
            .find(|(s, _)| *s == slot)
            .map(|(_, k)| *k)
            .ok_or_else(|| kerr("no registered nonce for this slot"))?;
        let st = sign_duty_unchecked(self.bond_root, &self.duty_secret, &nonce, slot, message)?;
        self.signed.push(st.clone());
        // The nonce secret plus the published statement reveals D;
        // it has no further honest use.
        self.nonces.retain(|(s, _)| *s != slot);
        Ok(st)
    }
}

// -------------------------------------------------------------- the bond

/// Everything a bond is, before money moves. `slash_script` and
/// `slash_fee_sats` are not in the script -- the pre-signatures
/// commit them -- but they are in the terms so every verifier
/// reconstructs the one slashing transaction and checks the
/// published signatures against it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BondTerms {
    pub duty_xonly: [u8; 32],
    pub stake_xonly: [u8; 32],
    /// The six other judges' STAKE keys (not duty keys: an extracted
    /// duty key must not become a pre-signer key in anyone's bond,
    /// and not guard keys: this module never touches the vault).
    pub other_stake_xonly: [[u8; 32]; OTHER_JUDGES],
    pub term_start: u64,
    pub duty_end: u64,
    pub challenge_window_seconds: u64,
    /// Unix time; CLTV in the expiry leaf, nLockTime of the
    /// withdrawal. Must be a timestamp, not a block height.
    pub term_end: u32,
    pub registry_root: [u8; 32],
    pub slash_script: ScriptBuf,
    pub slash_fee_sats: u64,
}

impl BondTerms {
    pub fn validate(&self) -> Result<(), TxError> {
        let mut seen: Vec<&[u8; 32]> = Vec::new();
        for k in [&self.duty_xonly, &self.stake_xonly]
            .into_iter()
            .chain(self.other_stake_xonly.iter())
        {
            XOnlyPublicKey::from_byte_array(*k)
                .map_err(|_| kerr("bond key is not a curve point"))?;
            if seen.contains(&k) {
                return Err(kerr("bond repeats a key; thresholds need distinct keys"));
            }
            seen.push(k);
        }
        if self.term_end < 500_000_000 {
            return Err(err("term_end is a block height, not a unix time"));
        }
        if self.term_start >= self.duty_end {
            return Err(err("duties end before the term starts"));
        }
        if self.challenge_window_seconds < MIN_CHALLENGE_WINDOW_SECONDS {
            return Err(err("challenge window under seven days"));
        }
        if self
            .duty_end
            .checked_add(self.challenge_window_seconds)
            .map(|t| t > self.term_end as u64)
            .unwrap_or(true)
        {
            return Err(err("duty_end + challenge window passes term_end"));
        }
        if self.slash_script.is_empty() || self.slash_script == anchor_script() {
            return Err(err("slashing destination is empty or anyone-can-spend"));
        }
        if self.slash_fee_sats == 0 {
            return Err(err("a zero-fee slashing transaction relays nowhere"));
        }
        Ok(())
    }

    /// `D` (and every bond key) is not a guard key and not the oracle
    /// group key: extraction must hand over one bond, never a seat in
    /// the vault or escrow leaves.
    pub fn check_key_separation(&self, set: &GuardSet) -> Result<(), TxError> {
        for k in [&self.duty_xonly, &self.stake_xonly]
            .into_iter()
            .chain(self.other_stake_xonly.iter())
        {
            if set.guard_xonly.contains(k) || &set.oracle_xonly == k {
                return Err(kerr("bond key reuses a guard/oracle key"));
            }
        }
        Ok(())
    }
}

fn bxonly(k: &[u8; 32]) -> Result<bitcoin::XOnlyPublicKey, TxError> {
    bitcoin::XOnlyPublicKey::from_slice(k).map_err(|_| kerr("key is not a curve point"))
}

/// `<D> CHECKSIGVERIFY <O1> CHECKSIG <O2..O6> CHECKSIGADD <5> >=`.
pub fn slash_leaf(terms: &BondTerms) -> Result<ScriptBuf, TxError> {
    terms.validate()?;
    let mut b = Builder::new()
        .push_x_only_key(&bxonly(&terms.duty_xonly)?)
        .push_opcode(OP_CHECKSIGVERIFY);
    for (i, k) in terms.other_stake_xonly.iter().enumerate() {
        b = b.push_x_only_key(&bxonly(k)?);
        b = b.push_opcode(if i == 0 { OP_CHECKSIG } else { OP_CHECKSIGADD });
    }
    Ok(b.push_int(SLASH_THRESHOLD).push_opcode(OP_GREATERTHANOREQUAL).into_script())
}

/// `<registry_root> DROP <term_end> CLTV DROP <S> CHECKSIG`. The
/// root costs 33 witness bytes on the honest exit and buys the
/// commitment binding described in the module docs.
pub fn expiry_leaf(terms: &BondTerms) -> Result<ScriptBuf, TxError> {
    terms.validate()?;
    Ok(Builder::new()
        .push_slice(terms.registry_root)
        .push_opcode(OP_DROP)
        .push_int(terms.term_end as i64)
        .push_opcode(OP_CLTV)
        .push_opcode(OP_DROP)
        .push_x_only_key(&bxonly(&terms.stake_xonly)?)
        .push_opcode(OP_CHECKSIG)
        .into_script())
}

fn build_output(leaves: Vec<(u8, ScriptBuf)>, spend_leaf: usize) -> Result<GuardedOutput, TxError> {
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let mut b = TaprootBuilder::new();
    for (depth, leaf) in &leaves {
        b = b.add_leaf(*depth, leaf.clone()).map_err(|e| err(format!("taproot: {e:?}")))?;
    }
    let info = b
        .finalize(
            &secp,
            UntweakedPublicKey::from_slice(&nums_internal_key().serialize())
                .map_err(|_| kerr("NUMS key"))?,
        )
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

/// The bond output, as (slash-leaf, expiry-leaf) views of one
/// scriptPubKey. NUMS internal key: no key path, no quiet exit.
pub fn bond_output(terms: &BondTerms) -> Result<(GuardedOutput, GuardedOutput), TxError> {
    let leaves = vec![(1, slash_leaf(terms)?), (1, expiry_leaf(terms)?)];
    Ok((build_output(leaves.clone(), 0)?, build_output(leaves, 1)?))
}

fn bond_tx(outpoint: OutPoint, outputs: Vec<TxOut>, locktime: u32) -> Transaction {
    Transaction {
        version: Version(2),
        lock_time: LockTime::from_consensus(locktime),
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            // Non-final, so the expiry nLockTime is enforced.
            sequence: Sequence(0xFFFF_FFFE),
            witness: Default::default(),
        }],
        output: outputs,
    }
}

/// THE slashing transaction, the only one the pre-signatures cover:
/// compensation script plus P2A anchor, declared fee, no locktime
/// (punishment must be broadcastable the minute evidence exists,
/// including inside the duty period).
pub fn slashing_tx(
    terms: &BondTerms,
    outpoint: OutPoint,
    amount_sats: u64,
) -> Result<Transaction, TxError> {
    terms.validate()?;
    let compensation = amount_sats
        .checked_sub(terms.slash_fee_sats + ANCHOR_SATS)
        .filter(|v| *v > P2TR_DUST_SATS)
        .ok_or_else(|| err("bond too small to slash after fee, anchor and dust"))?;
    Ok(bond_tx(
        outpoint,
        vec![
            TxOut { value: Amount::from_sat(compensation), script_pubkey: terms.slash_script.clone() },
            TxOut { value: Amount::from_sat(ANCHOR_SATS), script_pubkey: anchor_script() },
        ],
        0,
    ))
}

/// Honest exit: whole bond minus fee to the judge's chosen script,
/// nLockTime exactly `term_end` (CLTV compares against it).
pub fn expiry_tx(
    terms: &BondTerms,
    outpoint: OutPoint,
    amount_sats: u64,
    destination: &ScriptBuf,
    fee_sats: u64,
) -> Result<Transaction, TxError> {
    terms.validate()?;
    let value = amount_sats
        .checked_sub(fee_sats)
        .filter(|v| *v > P2TR_DUST_SATS)
        .ok_or_else(|| err("expiry fee leaves dust or less"))?;
    Ok(bond_tx(
        outpoint,
        vec![TxOut { value: Amount::from_sat(value), script_pubkey: destination.clone() }],
        terms.term_end,
    ))
}

/// BIP-342 sighash of the slashing transaction: what the six others
/// are asked to pre-sign at bonding, and what the extracted `D`
/// signs at punishment.
pub fn slashing_sighash(
    terms: &BondTerms,
    outpoint: OutPoint,
    amount_sats: u64,
) -> Result<[u8; 32], TxError> {
    let (slash, _) = bond_output(terms)?;
    let tx = slashing_tx(terms, outpoint, amount_sats)?;
    let prev = TxOut { value: Amount::from_sat(amount_sats), script_pubkey: slash.script_pubkey.clone() };
    sighash_v2(&tx, &prev, &slash.leaf)
}

/// One other judge's pre-signature (plain BIP-340, stake key).
pub fn presign_slashing(
    other_stake_secret: &SecretKey,
    sighash: &[u8; 32],
    seed: [u8; 32],
) -> [u8; 64] {
    sign_plain(other_stake_secret, sighash, seed)
}

/// Verify published pre-signatures against the reconstructed
/// slashing transaction. An invalid non-empty signature is an error,
/// not a skip: BIP-342 would reject the whole spend, so a record
/// carrying one is a bond that cannot be slashed as published.
pub fn verify_slash_presigs(
    terms: &BondTerms,
    outpoint: OutPoint,
    amount_sats: u64,
    presigs: &[Option<[u8; 64]>; OTHER_JUDGES],
) -> Result<usize, TxError> {
    let sighash = slashing_sighash(terms, outpoint, amount_sats)?;
    let secp = Secp256k1::verification_only();
    let mut count = 0;
    for (i, sig) in presigs.iter().enumerate() {
        if let Some(sig) = sig {
            let key = XOnlyPublicKey::from_byte_array(terms.other_stake_xonly[i])
                .map_err(|_| kerr("other stake key is not a point"))?;
            secp.verify_schnorr(
                &secp256k1::schnorr::Signature::from_byte_array(*sig),
                &sighash,
                &key,
            )
            .map_err(|_| err("published slashing pre-signature does not verify"))?;
            count += 1;
        }
    }
    Ok(count)
}

/// Assemble the slash witness: `[O6..O1, D, script, control]` (the
/// leaf consumes `D` first, so `D` is on top). Refuses fewer than
/// five pre-signatures; attackers rehearsing against Core assemble
/// by hand, as in the guarded example.
pub fn assemble_slashing_witness(
    tx: &mut Transaction,
    slash: &GuardedOutput,
    duty_sig: [u8; 64],
    presigs: &[Option<[u8; 64]>; OTHER_JUDGES],
) -> Result<(), TxError> {
    if presigs.iter().filter(|s| s.is_some()).count() < SLASH_THRESHOLD as usize {
        return Err(err("fewer than five other judges pre-signed: not a slashable bond"));
    }
    let mut items: Vec<Vec<u8>> =
        presigs.iter().rev().map(|s| s.map(|x| x.to_vec()).unwrap_or_default()).collect();
    items.push(duty_sig.to_vec());
    items.push(slash.leaf.to_bytes());
    items.push(slash.control_block.serialize());
    tx.input[0].witness = bitcoin::Witness::from_slice(&items);
    Ok(())
}

/// Punishment, whole: extracted `D` plus the published
/// pre-signatures, nobody else involved.
pub fn complete_slashing(
    terms: &BondTerms,
    outpoint: OutPoint,
    amount_sats: u64,
    presigs: &[Option<[u8; 64]>; OTHER_JUDGES],
    duty_secret: &SecretKey,
) -> Result<Transaction, TxError> {
    let (slash, _) = bond_output(terms)?;
    let mut tx = slashing_tx(terms, outpoint, amount_sats)?;
    let sighash = slashing_sighash(terms, outpoint, amount_sats)?;
    let duty_sig = sign_plain(duty_secret, &sighash, [0x5A; 32]);
    assemble_slashing_witness(&mut tx, &slash, duty_sig, presigs)?;
    Ok(tx)
}

/// Honest withdrawal, signed by the stake key.
pub fn complete_expiry(
    terms: &BondTerms,
    outpoint: OutPoint,
    amount_sats: u64,
    destination: &ScriptBuf,
    fee_sats: u64,
    stake_secret: &SecretKey,
) -> Result<Transaction, TxError> {
    let (_, expiry) = bond_output(terms)?;
    let mut tx = expiry_tx(terms, outpoint, amount_sats, destination, fee_sats)?;
    let prev = TxOut { value: Amount::from_sat(amount_sats), script_pubkey: expiry.script_pubkey.clone() };
    let sighash = sighash_v2(&tx, &prev, &expiry.leaf)?;
    tx.input[0].witness = bitcoin::Witness::from_slice(&[
        sign_plain(stake_secret, &sighash, [0x3C; 32]).to_vec(),
        expiry.leaf.to_bytes(),
        expiry.control_block.serialize(),
    ]);
    Ok(tx)
}

// ------------------------------------------------- registry and the gate

/// A published bond: terms, where the money is, the registered
/// commitments and the other judges' pre-signatures. Everything a
/// verifier needs, nothing secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BondRecord {
    pub terms: BondTerms,
    pub outpoint: OutPoint,
    pub amount_sats: u64,
    pub commitments: Vec<NonceCommitment>,
    pub slash_presigs: [Option<[u8; 64]>; OTHER_JUDGES],
}

impl BondRecord {
    /// A record is valid only if the commitments hash to the root
    /// inside the bond script AND at least five others provably
    /// pre-signed the slashing transaction. A bond missing either is
    /// decoration, and is refused here rather than discovered at
    /// punishment time.
    pub fn validate(&self) -> Result<(), TxError> {
        self.terms.validate()?;
        if commitments_root(&self.terms.duty_xonly, &self.commitments)?
            != self.terms.registry_root
        {
            return Err(err("commitments do not hash to the root inside the bond"));
        }
        let n = verify_slash_presigs(
            &self.terms,
            self.outpoint,
            self.amount_sats,
            &self.slash_presigs,
        )?;
        if n < SLASH_THRESHOLD as usize {
            return Err(err("fewer than five slashing pre-signatures published"));
        }
        Ok(())
    }

    pub fn commitment(&self, slot: DutySlot) -> Option<&NonceCommitment> {
        self.commitments.iter().find(|c| c.slot == slot)
    }

    /// Verify a duty statement under this bond's registered nonce.
    pub fn verify_statement(&self, st: &DutyStatement) -> Result<(), TxError> {
        let c = self
            .commitment(st.slot)
            .ok_or_else(|| err("no commitment registered for this slot"))?;
        verify_duty_statement(&self.terms.registry_root, &self.terms.duty_xonly, c, st)
    }
}

/// The gate: skin in the game or no seat. Eligible for an epoch only
/// with a valid (slashable, root-bound) bond of at least
/// `required_sats`, the epoch's time inside the duty period, and a
/// registered commitment for every duty kind of that epoch. No
/// stake, insufficient stake, expired duties and unregistered epochs
/// are all refused by the same door.
pub fn check_eligible(
    record: &BondRecord,
    required_sats: u64,
    epoch: u64,
    epoch_time: u64,
) -> Result<(), TxError> {
    if required_sats == 0 {
        return Err(err("a zero stake requirement is not a gate"));
    }
    record.validate()?;
    if record.amount_sats < required_sats {
        return Err(err("bond under the required stake"));
    }
    if epoch_time < record.terms.term_start || epoch_time > record.terms.duty_end {
        return Err(err("epoch outside the bond's duty period"));
    }
    for kind in DutyKind::ALL {
        if record.commitment(DutySlot { epoch, kind }).is_none() {
            return Err(err("no nonce commitment for every duty kind of this epoch"));
        }
    }
    Ok(())
}

/// The pure registry: admitted bonds, one per duty key and outpoint.
/// Admission is validation, not a vote; which registry is canonical
/// is the same pinning question as the guard set.
#[derive(Debug, Default, Clone)]
pub struct JudgeRegistry {
    pub bonds: Vec<BondRecord>,
}

impl JudgeRegistry {
    pub fn admit(&mut self, record: BondRecord) -> Result<(), TxError> {
        record.validate()?;
        if self.bonds.iter().any(|b| b.terms.duty_xonly == record.terms.duty_xonly) {
            return Err(err("duty key already bonded; one canonical bond per judge"));
        }
        if self.bonds.iter().any(|b| b.outpoint == record.outpoint) {
            return Err(err("outpoint already backs another bond"));
        }
        self.bonds.push(record);
        Ok(())
    }

    /// Duty keys allowed to judge this epoch, in admission order.
    pub fn eligible(&self, required_sats: u64, epoch: u64, epoch_time: u64) -> Vec<[u8; 32]> {
        self.bonds
            .iter()
            .filter(|b| check_eligible(b, required_sats, epoch, epoch_time).is_ok())
            .map(|b| b.terms.duty_xonly)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;

    pub(crate) fn secret(b: u8) -> SecretKey {
        let mut k = [0u8; 32];
        k[0] = 0x11;
        k[31] = b;
        SecretKey::from_slice(&k).unwrap()
    }
    fn odd_y_secret(from: u8) -> SecretKey {
        (from..=255)
            .map(secret)
            .find(|sk| {
                let d: Scalar = (*sk).into();
                !d.base_point_mul().has_even_y()
            })
            .expect("an odd-Y test key exists")
    }
    const AMOUNT: u64 = 10_000_000;
    const DAY: u64 = 86_400;

    /// Duty key deliberately odd-Y, so parity is exercised, not
    /// assumed. Stake 30, others 40..45, compensation 90, epochs
    /// 1..=2, nonces 100...
    pub(crate) struct Fixture {
        pub duty: SecretKey,
        pub nonces: Vec<(DutySlot, SecretKey)>,
        pub record: BondRecord,
    }
    pub(crate) fn fixture() -> Fixture {
        let duty = odd_y_secret(200);
        let mut nonces = Vec::new();
        let mut n = 100u8;
        for epoch in [1u64, 2] {
            for kind in DutyKind::ALL {
                nonces.push((DutySlot { epoch, kind }, secret(n)));
                n += 1;
            }
        }
        let commitments: Vec<_> =
            nonces.iter().map(|(s, k)| duty_commitment(k, *s)).collect();
        let duty_xonly = xonly_of_secret(&duty);
        let secp = Secp256k1::new();
        let comp = secp256k1::PublicKey::from_secret_key(&secp, &secret(90)).serialize();
        let duty_end = 1_700_000_000 + 30 * DAY;
        let terms = BondTerms {
            duty_xonly,
            stake_xonly: xonly_of_secret(&secret(30)),
            other_stake_xonly: std::array::from_fn(|i| xonly_of_secret(&secret(40 + i as u8))),
            term_start: 1_700_000_000,
            duty_end,
            challenge_window_seconds: 7 * DAY,
            term_end: (duty_end + 14 * DAY) as u32,
            registry_root: commitments_root(&duty_xonly, &commitments).unwrap(),
            slash_script: crate::tx::payout_script_pubkey(&comp).unwrap(),
            slash_fee_sats: 2_000,
        };
        let outpoint = OutPoint {
            txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                [9u8; 32],
            )),
            vout: 1,
        };
        let sighash = slashing_sighash(&terms, outpoint, AMOUNT).unwrap();
        // Exactly five of six pre-sign: the minimum the gate accepts.
        let mut presigs: [Option<[u8; 64]>; OTHER_JUDGES] = [None; OTHER_JUDGES];
        for i in 0..5 {
            presigs[i] = Some(presign_slashing(&secret(40 + i as u8), &sighash, [50 + i as u8; 32]));
        }
        Fixture {
            duty,
            nonces,
            record: BondRecord { terms, outpoint, amount_sats: AMOUNT, commitments, slash_presigs: presigs },
        }
    }
    fn slot(epoch: u64, kind: DutyKind) -> DutySlot {
        DutySlot { epoch, kind }
    }
    fn sign(f: &Fixture, slot: DutySlot, msg: &[u8]) -> DutyStatement {
        let k = f.nonces.iter().find(|(s, _)| *s == slot).unwrap().1;
        sign_duty_unchecked(f.record.terms.registry_root, &f.duty, &k, slot, msg).unwrap()
    }

    #[test]
    fn honest_statement_verifies_and_wrong_nonce_is_refused() {
        let f = fixture();
        let s = slot(1, DutyKind::PriceProposal);
        let st = sign(&f, s, b"BTC 90000.00");
        f.record.verify_statement(&st).unwrap();
        // A fresh, unregistered nonce -- the cheating judge's first
        // idea -- is refused even though the equation is sound.
        let rogue = sign_duty_unchecked(
            f.record.terms.registry_root, &f.duty, &secret(180), s, b"BTC 90000.00",
        )
        .unwrap();
        assert!(f.record.verify_statement(&rogue).is_err());
        // Tampered message, other slot's statement, other bond's root.
        let mut bad = st.clone();
        bad.message = b"BTC 1.00".to_vec();
        assert!(f.record.verify_statement(&bad).is_err());
        let other = sign(&f, slot(1, DutyKind::PriceAcceptance), b"BTC 90000.00");
        let c = *f.record.commitment(s).unwrap();
        assert!(verify_duty_statement(
            &f.record.terms.registry_root, &f.record.terms.duty_xonly, &c, &other,
        )
        .is_err());
        let mut foreign = st.clone();
        foreign.bond_root = [3u8; 32];
        assert!(f.record.verify_statement(&foreign).is_err());
    }

    #[test]
    fn equivocation_extracts_the_duty_key_and_it_signs_the_slash_leaf() {
        let f = fixture();
        let s = slot(1, DutyKind::PriceProposal);
        let proof = EquivocationProof {
            bond_root: f.record.terms.registry_root,
            duty_xonly: f.record.terms.duty_xonly,
            commitment: *f.record.commitment(s).unwrap(),
            first: sign(&f, s, b"BTC 90000.00"),
            second: sign(&f, s, b"BTC 45000.00"),
        };
        let extracted = verify_equivocation(&proof).unwrap();
        // The fixture duty secret has odd Y: extraction returns its
        // negation, the even-Y secret of the same x-only key.
        assert_ne!(extracted.secret_bytes(), f.duty.secret_bytes());
        assert_eq!(xonly_of_secret(&extracted), f.record.terms.duty_xonly);
        assert_eq!(extracted.secret_bytes(), even_y(&f.duty).serialize());
        // And that key is a working BIP-340 signer for the slash leaf.
        let tx = complete_slashing(
            &f.record.terms, f.record.outpoint, AMOUNT, &f.record.slash_presigs, &extracted,
        )
        .unwrap();
        let sighash = slashing_sighash(&f.record.terms, f.record.outpoint, AMOUNT).unwrap();
        let duty_sig = tx.input[0].witness.to_vec()[OTHER_JUDGES].clone();
        Secp256k1::verification_only()
            .verify_schnorr(
                &secp256k1::schnorr::Signature::from_slice(&duty_sig).unwrap(),
                &sighash,
                &XOnlyPublicKey::from_byte_array(f.record.terms.duty_xonly).unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn parity_sweep_extracts_every_combination() {
        // Both parities of duty and nonce, many keys: extraction is
        // exact, never a sign flip away.
        let root = [7u8; 32];
        let s = slot(9, DutyKind::EpochCheckpoint);
        let (mut odd_d, mut odd_k) = (0, 0);
        for i in 0..24u8 {
            let (duty, nonce) = (secret(150 + i), secret(60 + i));
            odd_d += !Scalar::from(duty).base_point_mul().has_even_y() as u32;
            odd_k += !Scalar::from(nonce).base_point_mul().has_even_y() as u32;
            let a = sign_duty_unchecked(root, &duty, &nonce, s, b"one").unwrap();
            let b = sign_duty_unchecked(root, &duty, &nonce, s, b"two").unwrap();
            let x = extract_duty_secret(
                &root, &xonly_of_secret(&duty), &duty_commitment(&nonce, s), &a, &b,
            )
            .unwrap();
            assert_eq!(x.secret_bytes(), even_y(&duty).serialize(), "i={i}");
        }
        assert!(odd_d > 0 && odd_d < 24 && odd_k > 0 && odd_k < 24, "both parities seen");
    }

    #[test]
    fn same_message_and_different_slots_extract_nothing() {
        let f = fixture();
        let s = slot(1, DutyKind::PriceProposal);
        let c = *f.record.commitment(s).unwrap();
        let (a, again) = (sign(&f, s, b"BTC 90000.00"), sign(&f, s, b"BTC 90000.00"));
        assert_eq!(a, again, "re-signing the same message is the identical statement");
        assert!(extract_duty_secret(
            &f.record.terms.registry_root, &f.record.terms.duty_xonly, &c, &a, &again,
        )
        .is_err());
        // A different slot has a different nonce: the API refuses,
        // and the naive formula over the two statements does not
        // produce the duty key either.
        let b = sign(&f, slot(2, DutyKind::PriceProposal), b"BTC 45000.00");
        assert!(extract_duty_secret(
            &f.record.terms.registry_root, &f.record.terms.duty_xonly, &c, &a, &b,
        )
        .is_err());
        let root = &f.record.terms.registry_root;
        let d = &f.record.terms.duty_xonly;
        let de = (challenge(root, d, a.slot, &a.r_xonly, &a.message)
            - challenge(root, d, b.slot, &b.r_xonly, &b.message))
        .into_option()
        .unwrap();
        let ds = MaybeScalar::from_slice(&a.s).unwrap() - MaybeScalar::from_slice(&b.s).unwrap();
        let candidate = (ds * scalar_inverse(de)).into_option().unwrap();
        assert_ne!(candidate.base_point_mul().serialize_xonly(), *d);
        // The honest signer refuses the second message itself.
        let mut signer =
            DutySigner::new(f.record.terms.registry_root, f.duty, f.nonces.clone());
        let first = signer.sign(s, b"BTC 90000.00").unwrap();
        assert_eq!(signer.sign(s, b"BTC 90000.00").unwrap(), first);
        assert!(signer.sign(s, b"BTC 45000.00").is_err(), "not even a correction");
    }

    #[test]
    fn eligibility_gate_refuses_no_stake_expired_and_unslashable() {
        let f = fixture();
        let t = f.record.terms.term_start + DAY;
        check_eligible(&f.record, AMOUNT, 1, t).unwrap();
        // Insufficient and zero requirements.
        assert!(check_eligible(&f.record, AMOUNT + 1, 1, t).is_err());
        assert!(check_eligible(&f.record, 0, 1, t).is_err());
        // Duties over (challenge window is not judging time), and an
        // epoch with no registered commitments.
        assert!(check_eligible(&f.record, AMOUNT, 1, f.record.terms.duty_end + 1).is_err());
        assert!(check_eligible(&f.record, AMOUNT, 3, t).is_err());
        // Four pre-signatures: money posted, punishment impossible.
        let mut weak = f.record.clone();
        weak.slash_presigs[4] = None;
        assert!(check_eligible(&weak, AMOUNT, 1, t).is_err());
        // A forged fifth pre-signature is an error, not a skip.
        let sighash = slashing_sighash(&f.record.terms, f.record.outpoint, AMOUNT).unwrap();
        weak.slash_presigs[4] = Some(presign_slashing(&secret(181), &sighash, [1u8; 32]));
        assert!(check_eligible(&weak, AMOUNT, 1, t).is_err());
        // Commitments swapped after bonding do not hash to the root
        // inside the script.
        let mut swapped = f.record.clone();
        swapped.commitments[0].r_xonly = xonly_of_secret(&secret(182));
        assert!(check_eligible(&swapped, AMOUNT, 1, t).is_err());
        // Registry: one canonical bond per duty key and outpoint.
        let mut reg = JudgeRegistry::default();
        reg.admit(f.record.clone()).unwrap();
        assert!(reg.admit(f.record.clone()).is_err());
        assert_eq!(reg.eligible(AMOUNT, 1, t), vec![f.record.terms.duty_xonly]);
        assert!(reg.eligible(AMOUNT + 1, 1, t).is_empty());
    }

    #[test]
    fn challenge_window_and_key_rules_are_enforced() {
        let f = fixture();
        let mut t = f.record.terms.clone();
        t.challenge_window_seconds = 6 * DAY;
        assert!(t.validate().is_err(), "under seven days");
        let mut t = f.record.terms.clone();
        t.term_end = (t.duty_end + 7 * DAY - 1) as u32;
        assert!(t.validate().is_err(), "window does not fit before expiry");
        t.term_end = (t.duty_end + 7 * DAY) as u32;
        t.validate().unwrap();
        let mut t = f.record.terms.clone();
        t.term_end = 900_000; // a height wearing a timestamp's clothes
        assert!(t.validate().is_err());
        let mut t = f.record.terms.clone();
        t.other_stake_xonly[5] = t.duty_xonly;
        assert!(t.validate().is_err(), "owner counted among the others");
        let mut t = f.record.terms.clone();
        t.slash_script = anchor_script();
        assert!(t.validate().is_err(), "anyone-can-spend destination");
        // Duty key must not be a guard key.
        let set = GuardSet {
            guard_xonly: std::array::from_fn(|i| {
                if i == 0 { f.record.terms.duty_xonly } else { xonly_of_secret(&secret(10 + i as u8)) }
            }),
            oracle_xonly: xonly_of_secret(&secret(20)),
        };
        assert!(f.record.terms.check_key_separation(&set).is_err());
        // Commitment rules: reused nonce, R = D, slot twice.
        let s = slot(1, DutyKind::PriceProposal);
        let c = duty_commitment(&secret(100), s);
        assert!(validate_commitments(&f.record.terms.duty_xonly, &[c, c]).is_err());
        let reused = NonceCommitment { slot: slot(2, DutyKind::PriceProposal), ..c };
        assert!(validate_commitments(&f.record.terms.duty_xonly, &[c, reused]).is_err());
        let self_nonce = NonceCommitment { slot: s, r_xonly: f.record.terms.duty_xonly };
        assert!(validate_commitments(&f.record.terms.duty_xonly, &[self_nonce]).is_err());
    }

    #[test]
    fn bond_scripts_bind_the_registry_and_the_threshold() {
        let f = fixture();
        let (slash, expiry) = bond_output(&f.record.terms).unwrap();
        assert_eq!(slash.script_pubkey, expiry.script_pubkey);
        let ops: Vec<_> = slash
            .leaf
            .instructions()
            .filter_map(|i| i.ok())
            .filter_map(|i| match i {
                bitcoin::blockdata::script::Instruction::Op(o) => Some(o),
                _ => None,
            })
            .collect();
        assert_eq!(ops.iter().filter(|o| **o == OP_CHECKSIGVERIFY).count(), 1);
        assert_eq!(ops.iter().filter(|o| **o == OP_CHECKSIG).count(), 1);
        assert_eq!(ops.iter().filter(|o| **o == OP_CHECKSIGADD).count(), 5);
        assert!(slash.leaf.to_bytes().windows(32).any(|w| w == f.record.terms.duty_xonly));
        assert!(expiry.leaf.to_bytes().windows(32).any(|w| w == f.record.terms.registry_root));
        // Different commitments, different bond address: the root is
        // in the scriptPubKey, not in a side file.
        let mut other = f.record.terms.clone();
        other.registry_root = [4u8; 32];
        assert_ne!(bond_output(&other).unwrap().0.script_pubkey, slash.script_pubkey);
        // Assembly itself refuses four others.
        let mut tx = slashing_tx(&f.record.terms, f.record.outpoint, AMOUNT).unwrap();
        let mut four = f.record.slash_presigs;
        four[4] = None;
        assert!(assemble_slashing_witness(&mut tx, &slash, [0u8; 64], &four).is_err());
    }

    #[test]
    fn slashing_outputs_are_fixed_and_redirect_kills_the_presigs() {
        let f = fixture();
        let tx = slashing_tx(&f.record.terms, f.record.outpoint, AMOUNT).unwrap();
        assert_eq!(tx.output.len(), 2, "compensation + anchor, no bounty");
        assert_eq!(tx.output[0].script_pubkey, f.record.terms.slash_script);
        assert_eq!(tx.output[1].script_pubkey, anchor_script());
        let outs: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
        assert_eq!(outs + f.record.terms.slash_fee_sats, AMOUNT, "conservation");
        assert_eq!(tx.lock_time.to_consensus_u32(), 0, "punishable immediately");
        // The judge knows D and would love the bond back: redirect
        // the compensation to himself and every pre-signature dies.
        let secp = Secp256k1::new();
        let mine = secp256k1::PublicKey::from_secret_key(&secp, &secret(30)).serialize();
        let mut theft = tx.clone();
        theft.output[0].script_pubkey = crate::tx::payout_script_pubkey(&mine).unwrap();
        let (slash, _) = bond_output(&f.record.terms).unwrap();
        let prev = TxOut { value: Amount::from_sat(AMOUNT), script_pubkey: slash.script_pubkey.clone() };
        let theft_hash = sighash_v2(&theft, &prev, &slash.leaf).unwrap();
        assert_ne!(theft_hash, slashing_sighash(&f.record.terms, f.record.outpoint, AMOUNT).unwrap());
        for (i, sig) in f.record.slash_presigs.iter().enumerate() {
            if let Some(sig) = sig {
                assert!(Secp256k1::verification_only()
                    .verify_schnorr(
                        &secp256k1::schnorr::Signature::from_byte_array(*sig),
                        &theft_hash,
                        &XOnlyPublicKey::from_byte_array(f.record.terms.other_stake_xonly[i]).unwrap(),
                    )
                    .is_err());
            }
        }
        // Expiry is the only quiet exit, and it is timelocked.
        let dest = crate::tx::payout_script_pubkey(&mine).unwrap();
        let out = complete_expiry(&f.record.terms, f.record.outpoint, AMOUNT, &dest, 1_000, &secret(30)).unwrap();
        assert_eq!(out.lock_time.to_consensus_u32(), f.record.terms.term_end);
        assert_eq!(out.input[0].sequence, Sequence(0xFFFF_FFFE));
        assert_eq!(out.output[0].value.to_sat(), AMOUNT - 1_000);
    }
}

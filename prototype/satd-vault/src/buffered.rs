//! The stability buffer and the HP-leg escrow, wired into the guarded
//! CETs (AUDIT_REMEDIATION_2026-12-17.md, "What is not closed" item 1;
//! exact design in `prototype/remediation/GUARDED_VAULT.md`,
//! "Integration gaps", now closed at the transaction level here).
//!
//! Until this module the regtest-proved guarded vault locked `2C` and
//! paid holder escrow + HP script + anchor, while the normative
//! integer system (`simulate.py::cet_payout_sats`, the emulated
//! engine) locks `2C + buffer` and needs five outputs per CET. This
//! module is that wiring, and only that: it does not build the joint
//! funding transaction (item 4), run a guard service (item 5), verify
//! rollup burns (item 7), or decide fund custody (item 9) -- the fund
//! script is an input, and who holds its keys stays open.
//!
//! What is here:
//!
//! * [`BufferedTerms`]: the buffer in satoshis, fixed at cycle start,
//!   carried beside the v2 terms and bound into the signed entry
//!   attestation ([`verify_p0_buffered`]) and every outcome message
//!   ([`outcome_message_buffered`]), so guards verify the exact buffer
//!   at setup and no attestation replays onto a different buffer.
//! * One integer waterfall, bit-for-bit the Python reference before
//!   dust handling: `net = 2C + buffer - cost`,
//!   `holder = min(floor(M/P1), net)`,
//!   `buffer_paid = min(buffer, net - holder)` split 20% fund
//!   (floored) / remainder HP fee, HP leg last. `cost` is the
//!   pre-signed fee plus the P2A anchor for a CET or refund, so the
//!   anchor is paid by the same waterfall the Python model charges
//!   as `network_fee_sats`; conservation in the transaction reads
//!   `holder + hp_leg + hp_fee + fund + anchor + fee == 2C + buffer`,
//!   exactly, enumerated over all 603 outcomes in the tests against
//!   the built transactions, not against this formula.
//! * Five outputs when all shares clear dust: holder escrow, HP-leg
//!   escrow (BULL2 holders of record -- `guarded::hp_leg_escrow_output`),
//!   HP fee to the hedge provider of record (the engine deliberately
//!   does not move that entitlement when BULL2 trades), fund share,
//!   anchor. The four P2TR scripts must be pairwise distinct: a
//!   builder that lets the fund script equal the HP fee script would
//!   let one party quietly take both.
//! * Dust rules, decided here and tested, never silent: a non-holder
//!   share at or below the 330-sat P2TR dust limit is not an output
//!   and is never folded into the fee (the v2 `split_outputs` dust-HP
//!   fold paid miners; this module does not repeat it). In a CET or
//!   refund it folds into the holder leg and is reported in
//!   [`BufferedPayout::dust_folded_sats`]; in a roll the holder leg is
//!   inside the successor vault at an exact amount, so dust stays in
//!   the change and is reported in [`BufferedRoll::dust_to_change_sats`]
//!   for the guard policy to see. The measured consequence: the fund
//!   share clears dust only when `buffer_paid >= 1,655` sats, so at
//!   the reference 3%/yr, 7-day rate a vault below 2,874,810 sats
//!   per side pays the fund nothing on-chain -- the share folds to
//!   the holder every cycle. That is a minimum-vault fact, pinned by
//!   test, not a rounding detail.
//! * Tail-low pays the holder the whole `net`. A single pre-signed
//!   tail CET cannot know how far below 0.5x the attested price is,
//!   and the buffer is subordinated to the holder, so the floor-price
//!   waterfall (which would still pay the buffer out in a deep crash)
//!   is wrong for the tail. The cost, declared: a discontinuity at
//!   the floor equal to the buffer the floor step still pays (5,153
//!   sats on the canonical vault at a 1,000-sat fee, measured in the
//!   tests) -- a price one cent below the floor gives the holder that
//!   much more than the floor step. Removing it needs priced steps
//!   below 0.5x, which changes the 603-outcome coverage decision and
//!   is not this module's call. Tail-high keeps the 8.0x clamp.
//! * Refund at an attested price (the same waterfall, price known,
//!   no tail ambiguity) and the cooperative roll. The roll is where
//!   the old single-input shape breaks: the holder leg is exactly the
//!   successor's per-side collateral, the old HP leg belongs to the
//!   old BULL2 holders, and the successor buffer is new money, so a
//!   wired roll necessarily carries top-up inputs for the new HP
//!   collateral, the new buffer and the fee. [`roll_tx_buffered`]
//!   computes every output from the two terms and the attested price
//!   -- the caller supplies inputs and scripts, never amounts -- and
//!   refuses a roll whose holder is short, whose successor is not
//!   priced at the attested price, or whose change would be dust.
//!   Signing the top-up inputs is the funder's act and the guard
//!   policy check is item 5; the vault input's BIP-342 sighash over
//!   all inputs is [`sighash_buffered_roll`], each top-up's BIP-341
//!   key-path sighash is [`sighash_buffered_roll_topup`], and Core
//!   has judged both in regtest (`rehearse_buffered_roll.py`).
//!
//! Engine divergence, named not papered over: the emulated engine
//! books the buffer in US cents (`stability_buffer_cents`), this
//! module and `simulate.py` lock it in satoshis fixed at cycle start,
//! so its dollar value floats with BTC. Reconciling the engine's
//! cent accounting with the locked satoshis is the bridge front's
//! work (item 7); the satoshis here are what a CET can actually pay.
//!
//! Regtest/signet only. No mainnet, no real BTC, no token.

use bitcoin::hashes::Hash;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{absolute::LockTime, transaction::Version};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut};
use secp256k1::{Secp256k1, XOnlyPublicKey};
use sha2::{Digest, Sha256};

use crate::guarded::{
    anchor_script, err, guarded_vault, kerr, outcome_v2, spend_tx, GuardSet, OutcomeKind,
    P0Attestation, V2Outcome, ANCHOR_SATS, MIN_COLLATERAL_V2_SATS, P0_MAX_AGE_SECONDS,
};
use crate::terms::{VaultTerms, P2TR_DUST_SATS, SATS_PER_BTC};
use crate::tx::TxError;

/// The fund's share of the stability buffer actually paid: 20%,
/// floored, remainder to the hedge provider of record. A published
/// constant, not a per-vault parameter (`simulate.py` default and the
/// engine's `FUND_SHARE_STABILITY_BPS` agree), so no vault can be
/// guard-signed with a zero fund share.
pub const FUND_SHARE_STABILITY_BPS: u64 = 2_000;
/// Smallest `buffer_paid` whose floored 20% fund share clears P2TR
/// dust: `floor(1655 * 2000 / 10000) = 331 > 330`, and 1,654 gives
/// 330 exactly. Below it the fund share folds to the holder.
pub const MIN_BUFFER_PAID_FOR_FUND_SATS: u64 = 1_655;

/// One cycle's pre-funded stability buffer in satoshis,
/// `ceil(C * rate_bps_annual * days / (10000 * 365))` -- rounded up,
/// fully funded, fixed in satoshis at cycle start so its dollar
/// value floats with BTC. Bit-for-bit `simulate.py::
/// stability_buffer_sats`. The rate is a per-cycle negotiated
/// parameter, not a protocol constant; `None` on a zero collateral
/// or zero-length cycle, or a buffer past `u64`.
pub fn stability_buffer_sats(collateral_sats: u64, rate_bps_annual: u64, days: u64) -> Option<u64> {
    if collateral_sats == 0 || days == 0 {
        return None;
    }
    let num = collateral_sats as u128 * rate_bps_annual as u128 * days as u128;
    let den = 10_000u128 * 365;
    u64::try_from(num.div_ceil(den)).ok()
}

/// V2 terms plus the pre-funded buffer, in satoshis. The vault locks
/// one joint `2C + buffer` UTXO. A zero buffer is representable (a
/// negotiated zero rate) and settles correctly, but it is the old
/// unbuffered economics with an HP-leg escrow; whether a cycle may
/// run at zero is guard/engine policy, and the exact satoshis are
/// committed in the signed attestation either way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferedTerms {
    pub terms: VaultTerms,
    pub buffer_sats: u64,
}

impl BufferedTerms {
    pub fn new(terms: VaultTerms, buffer_sats: u64) -> Result<Self, TxError> {
        let bt = Self { terms, buffer_sats };
        bt.validate()?;
        Ok(bt)
    }
    /// Terms re-derive, the v2 grid minimum holds, and the locked
    /// total fits the money supply. Every builder here runs this:
    /// the fields are public, so edited terms must not build.
    pub fn validate(&self) -> Result<(), TxError> {
        self.terms.validate().map_err(kerr)?;
        if self.terms.collateral_sats < MIN_COLLATERAL_V2_SATS {
            return Err(err(
                "collateral too small for the v2 grid: the 8.0x holder share would be dust",
            ));
        }
        let total = self.terms.total_sats() as u128 + self.buffer_sats as u128;
        if total > 21_000_000u128 * SATS_PER_BTC as u128 {
            return Err(err("2C + buffer exceeds the 21M BTC money supply"));
        }
        Ok(())
    }
    /// `2C + buffer`, the exact prevout value every spend requires.
    pub fn total_sats(&self) -> u64 {
        self.terms.total_sats() + self.buffer_sats
    }
}

// ------------------------------------------------- signed entry terms

/// The 32-byte message a buffered `P0` attestation signs: the v2
/// fields plus the buffer satoshis and the fund-share constant, under
/// its own domain, so a v2 attestation never validates a buffered
/// vault and a buffered one never replays onto another buffer.
pub fn p0_message_buffered(set: &GuardSet, bt: &BufferedTerms, window_end: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SATD-P0-ATTESTATION-v2-BUFFERED");
    h.update(set.set_id());
    h.update(bt.terms.user_pubkey);
    h.update(bt.terms.hp_pubkey);
    h.update(bt.terms.mint_cents.to_be_bytes());
    h.update(bt.terms.p0_cents.to_be_bytes());
    h.update(bt.buffer_sats.to_be_bytes());
    h.update(FUND_SHARE_STABILITY_BPS.to_be_bytes());
    h.update(window_end.to_be_bytes());
    h.update(bt.terms.created_at.to_be_bytes());
    h.finalize().into()
}

/// [`crate::guarded::verify_p0`] with the buffer inside the signature:
/// guards verify the exact buffer at setup, before adaptor-signing
/// CETs that spend it.
pub fn verify_p0_buffered(
    set: &GuardSet,
    bt: &BufferedTerms,
    att: &P0Attestation,
) -> Result<(), TxError> {
    set.validate()?;
    bt.validate()?;
    if att.p0_cents != bt.terms.p0_cents {
        return Err(err("attested P0 is not the terms P0"));
    }
    if att.window_end > bt.terms.created_at
        || bt.terms.created_at - att.window_end > P0_MAX_AGE_SECONDS
    {
        return Err(err("P0 window is stale or in the future"));
    }
    let msg = p0_message_buffered(set, bt, att.window_end);
    let sig = secp256k1::schnorr::Signature::from_byte_array(att.signature);
    let key = XOnlyPublicKey::from_byte_array(set.oracle_xonly)
        .map_err(|_| kerr("oracle key is not a point"))?;
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &msg, &key)
        .map_err(|_| err("buffered P0 signature does not verify under the pinned oracle group"))
}

/// Outcome message for a buffered CET: the v2 binding plus the
/// buffer, own domain. Two vaults identical but for the buffer get
/// different adaptor points, so an attestation adapts one outcome of
/// one buffered vault under one set. (The v3 tier/subset message is
/// item 2's port; this does not claim to be it.)
pub fn outcome_message_buffered(bt: &BufferedTerms, set: &GuardSet, o: &V2Outcome) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SATD-DLC-OUTCOME-v2-BUFFERED");
    h.update(bt.terms.vault_id);
    h.update(set.set_id());
    h.update(bt.buffer_sats.to_be_bytes());
    h.update((o.index as u32).to_be_bytes());
    h.update([match o.kind {
        OutcomeKind::TailLow => 0u8,
        OutcomeKind::Grid => 1,
        OutcomeKind::TailHigh => 2,
    }]);
    h.update(o.price_bps.to_be_bytes());
    h.finalize().into()
}

// ---------------------------------------------------------- waterfall

/// Every satoshi of `net`, named. Shares are the amounts that become
/// outputs (zero = no output); `dust_folded_sats` is already inside
/// `holder_sats` and reported so the fold is never silent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferedPayout {
    pub holder_sats: u64,
    pub hp_leg_sats: u64,
    pub hp_fee_sats: u64,
    pub fund_sats: u64,
    pub dust_folded_sats: u64,
    /// `owed - holder` before any dust fold, in satoshis (`u128`: a
    /// one-cent price owes more than `u64` satoshis on paper). The
    /// network cost is inside it, as in the Python reference: the
    /// holder cannot receive sats paid to miners or the anchor.
    pub shortfall_sats: u128,
}

struct Raw {
    holder: u64,
    hp_leg: u64,
    hp_fee: u64,
    fund: u64,
    shortfall: u128,
}

/// The Python waterfall exactly, no dust handling. `cost` leaves
/// first (fee + anchor, or zero inside a roll where the fee is the
/// top-up's).
fn waterfall(bt: &BufferedTerms, price_cents: u64, cost_sats: u64) -> Result<Raw, TxError> {
    if price_cents == 0 {
        return Err(err("zero settlement price"));
    }
    let total = bt.total_sats();
    if cost_sats >= total {
        return Err(err("fee + anchor consumes the whole vault"));
    }
    let net = total - cost_sats;
    let owed = bt.terms.mint_cents as u128 * SATS_PER_BTC as u128 / price_cents as u128;
    let holder = owed.min(net as u128) as u64;
    let buffer_paid = bt.buffer_sats.min(net - holder);
    let fund = (buffer_paid as u128 * FUND_SHARE_STABILITY_BPS as u128 / 10_000) as u64;
    Ok(Raw {
        holder,
        hp_leg: net - holder - buffer_paid,
        hp_fee: buffer_paid - fund,
        fund,
        shortfall: owed - holder as u128,
    })
}

fn fold_dust_to_holder(raw: Raw) -> Result<BufferedPayout, TxError> {
    let mut p = BufferedPayout {
        holder_sats: raw.holder,
        hp_leg_sats: raw.hp_leg,
        hp_fee_sats: raw.hp_fee,
        fund_sats: raw.fund,
        dust_folded_sats: 0,
        shortfall_sats: raw.shortfall,
    };
    for share in [&mut p.hp_leg_sats, &mut p.hp_fee_sats, &mut p.fund_sats] {
        if *share > 0 && *share <= P2TR_DUST_SATS {
            p.dust_folded_sats += *share;
            p.holder_sats += *share;
            *share = 0;
        }
    }
    if p.holder_sats <= P2TR_DUST_SATS {
        return Err(err("holder leg at or below dust: no relayable settlement"));
    }
    Ok(p)
}

/// The waterfall at a known price with an explicit network cost
/// (`fee + anchor` for a CET or refund; this is the Python
/// `network_fee_sats`), dust folded to the holder. Refunds use this
/// directly; CETs go through [`buffered_cet_payout`], which owns the
/// tail rule.
pub fn buffered_payout_at_price(
    bt: &BufferedTerms,
    price_cents: u64,
    cost_sats: u64,
) -> Result<BufferedPayout, TxError> {
    bt.validate()?;
    fold_dust_to_holder(waterfall(bt, price_cents, cost_sats)?)
}

/// One pre-signed outcome's payout. The outcome must re-derive from
/// the terms whole -- its fields are public, and a conserving but
/// invented split under a real index is exactly what a colluding
/// setup would hand a guard (the unbuffered `cet_tx_v2` checks
/// conservation only; this builder is stricter and says so).
/// Tail-low: the holder takes the whole `net`, buffer subordinated,
/// HP leg and fees zero. Grid and tail-high: the waterfall at the
/// outcome's grid price.
pub fn buffered_cet_payout(
    bt: &BufferedTerms,
    outcome: &V2Outcome,
    fee_sats: u64,
) -> Result<BufferedPayout, TxError> {
    bt.validate()?;
    if outcome_v2(&bt.terms, outcome.index) != Some(*outcome) {
        return Err(err("outcome does not re-derive from the terms"));
    }
    let cost = fee_sats
        .checked_add(ANCHOR_SATS)
        .ok_or_else(|| err("fee overflows"))?;
    if outcome.kind == OutcomeKind::TailLow {
        if cost >= bt.total_sats() {
            return Err(err("fee + anchor consumes the whole vault"));
        }
        let net = bt.total_sats() - cost;
        if net <= P2TR_DUST_SATS {
            return Err(err("holder leg at or below dust: no relayable settlement"));
        }
        // Shortfall is price-dependent and the tail price is not in
        // the CET; the ledger computes it against the confirmed
        // payout and the attested price, never from this struct.
        return Ok(BufferedPayout {
            holder_sats: net,
            hp_leg_sats: 0,
            hp_fee_sats: 0,
            fund_sats: 0,
            dust_folded_sats: 0,
            shortfall_sats: 0,
        });
    }
    fold_dust_to_holder(waterfall(bt, outcome.price_cents, cost)?)
}

// ------------------------------------------------------------ spends

/// The four P2TR destinations of a wired settlement. Escrows come
/// from `guarded::escrow_output` / `guarded::hp_leg_escrow_output`;
/// the HP fee script is the hedge provider of record's; the fund
/// script is an input because reserve custody is still open
/// (item 9) -- this module wires the output, it does not invent a
/// custodian.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementScripts {
    pub holder_escrow: ScriptBuf,
    pub hp_leg_escrow: ScriptBuf,
    pub hp_fee: ScriptBuf,
    pub fund: ScriptBuf,
}

fn is_p2tr(s: &ScriptBuf) -> bool {
    let b = s.as_bytes();
    b.len() == 34 && b[0] == 0x51 && b[1] == 0x20
}

impl SettlementScripts {
    pub fn validate(&self) -> Result<(), TxError> {
        let all = [
            &self.holder_escrow,
            &self.hp_leg_escrow,
            &self.hp_fee,
            &self.fund,
        ];
        if !all.iter().all(|s| is_p2tr(s)) {
            return Err(err(
                "settlement scripts must be P2TR: the dust rule is the P2TR limit",
            ));
        }
        for i in 0..all.len() {
            for j in i + 1..all.len() {
                if all[i] == all[j] {
                    return Err(err(
                        "settlement scripts repeat: escrows, HP fee and fund must be distinct",
                    ));
                }
            }
        }
        Ok(())
    }
}

fn payout_outputs(p: &BufferedPayout, s: &SettlementScripts) -> Vec<TxOut> {
    let mut out = vec![TxOut {
        value: Amount::from_sat(p.holder_sats),
        script_pubkey: s.holder_escrow.clone(),
    }];
    for (v, script) in [
        (p.hp_leg_sats, &s.hp_leg_escrow),
        (p.hp_fee_sats, &s.hp_fee),
        (p.fund_sats, &s.fund),
    ] {
        if v > 0 {
            out.push(TxOut {
                value: Amount::from_sat(v),
                script_pubkey: script.clone(),
            });
        }
    }
    out.push(TxOut {
        value: Amount::from_sat(ANCHOR_SATS),
        script_pubkey: anchor_script(),
    });
    out
}

fn check_prevout(bt: &BufferedTerms, prevout: &TxOut) -> Result<(), TxError> {
    if prevout.value.to_sat() != bt.total_sats() {
        return Err(err("prevout is not exactly 2C + buffer"));
    }
    Ok(())
}

/// One wired CET: guarded vault (`2C + buffer`) -> holder escrow +
/// HP-leg escrow + HP fee + fund share + anchor, dust shares folded
/// to the holder. The vault script is re-derived from the terms and
/// set, never taken from the caller.
pub fn cet_tx_buffered(
    bt: &BufferedTerms,
    set: &GuardSet,
    outpoint: OutPoint,
    prevout: &TxOut,
    outcome: &V2Outcome,
    scripts: &SettlementScripts,
    fee_sats: u64,
) -> Result<Transaction, TxError> {
    scripts.validate()?;
    check_prevout(bt, prevout)?;
    let vault = guarded_vault(&bt.terms, set)?;
    let p = buffered_cet_payout(bt, outcome, fee_sats)?;
    spend_tx(
        outpoint,
        prevout,
        &vault.script_pubkey,
        payout_outputs(&p, scripts),
        0,
    )
}

/// A wired refund at an attested price: the same five-output
/// waterfall, timelocked, anchor included. The price is known when
/// guards co-sign an update, so below the floor the holder takes
/// collateral then buffer by the formula itself -- no tail rule.
#[allow(clippy::too_many_arguments)]
pub fn refund_tx_buffered(
    bt: &BufferedTerms,
    set: &GuardSet,
    outpoint: OutPoint,
    prevout: &TxOut,
    price_cents: u64,
    scripts: &SettlementScripts,
    fee_sats: u64,
    locktime: u32,
) -> Result<Transaction, TxError> {
    scripts.validate()?;
    check_prevout(bt, prevout)?;
    let vault = guarded_vault(&bt.terms, set)?;
    let cost = fee_sats
        .checked_add(ANCHOR_SATS)
        .ok_or_else(|| err("fee overflows"))?;
    let p = buffered_payout_at_price(bt, price_cents, cost)?;
    spend_tx(
        outpoint,
        prevout,
        &vault.script_pubkey,
        payout_outputs(&p, scripts),
        locktime,
    )
}

// --------------------------------------------------------------- roll

/// A built cooperative roll plus the amounts the guard policy must
/// see: what the top-up had to cover, the change, and the dust that
/// stayed in the change instead of becoming outputs.
#[derive(Debug, Clone)]
pub struct BufferedRoll {
    pub tx: Transaction,
    /// Minimum top-up: new HP collateral + new buffer + fee, minus
    /// any dust shares the old vault leaves behind.
    pub topup_needed_sats: u64,
    pub change_sats: u64,
    pub dust_to_change_sats: u64,
    pub hp_leg_sats: u64,
    pub hp_fee_sats: u64,
    pub fund_sats: u64,
}

/// The wired cooperative roll, amounts computed, never supplied.
///
/// Old vault + top-up inputs -> successor vault (`2C2 + buffer2`) +
/// old HP-leg escrow + old HP fee + old fund share + change. The
/// holder leg at the attested price is `floor(M/P1)`, which is
/// exactly the successor's per-side collateral when the successor is
/// priced at that price with the same notional -- both required
/// here -- so the holder's collateral rolls inside the transaction
/// and the top-up funds the new HP side, the new buffer and the fee.
/// No anchor: a live cooperative transaction pays a current fee.
///
/// Refused, each by name: a short holder (`floor(M/P1)` past the old
/// `2C + buffer` -- that vault settles, it does not roll at the same
/// notional), a successor not priced at the attested price or with
/// another notional, the same guard set not assumed (rotation at the
/// roll is guard policy, item 5; this builder is one set), repeated
/// or non-P2TR or dust top-up inputs, an underfunded top-up, and
/// dust change (add or remove sats; nothing is silently burned to
/// the fee). Slightly below the floor a roll can still close while
/// the buffer covers the shortfall -- the buffer doing its job --
/// with the HP leg at zero.
///
/// Proved in Bitcoin Core regtest 2026-12-17
/// (`prototype/regtest/rehearse_buffered_roll.py`): the +10% roll at
/// 525 vB with a real funder signature, its successor settling
/// through an adaptor-locked CET, and a 0.4999x three-input roll at
/// 497 vB with the dust fund share in the change; Core refused the
/// dummy top-up witness, a one-satoshi mis-stated prevout, the buffer
/// moved to the change after signing, and the pair with fewer than
/// five guards. What this is not: the guard policy check (new bundle
/// verified whole, entry attestation, attested rather than scenario
/// price, item 5). Named in GUARDED_VAULT.md, not claimed here.
#[allow(clippy::too_many_arguments)]
pub fn roll_tx_buffered(
    old: &BufferedTerms,
    new: &BufferedTerms,
    set: &GuardSet,
    old_outpoint: OutPoint,
    old_prevout: &TxOut,
    price_cents: u64,
    scripts: &SettlementScripts,
    topups: &[(OutPoint, TxOut)],
    change_script: &ScriptBuf,
    fee_sats: u64,
) -> Result<BufferedRoll, TxError> {
    old.validate()?;
    new.validate()?;
    scripts.validate()?;
    check_prevout(old, old_prevout)?;
    if new.terms.mint_cents != old.terms.mint_cents {
        return Err(err("successor notional differs: a roll keeps M"));
    }
    if new.terms.p0_cents != price_cents {
        return Err(err("successor is not priced at the attested roll price"));
    }
    if new.terms.created_at <= old.terms.created_at {
        return Err(err("successor does not start after the old vault"));
    }
    if !is_p2tr(change_script) {
        return Err(err("change script must be P2TR"));
    }
    let raw = waterfall(old, price_cents, 0)?;
    if raw.shortfall > 0 {
        return Err(err(
            "holder is short at the roll price: this vault settles, it does not roll at the same notional",
        ));
    }
    if raw.holder != new.terms.collateral_sats {
        return Err(err("holder leg is not the successor collateral"));
    }
    let old_vault = guarded_vault(&old.terms, set)?;
    if old_prevout.script_pubkey != old_vault.script_pubkey {
        return Err(err("prevout does not pay the guarded vault script"));
    }
    let new_vault = guarded_vault(&new.terms, set)?;
    if [
        &scripts.holder_escrow,
        &scripts.hp_leg_escrow,
        &scripts.hp_fee,
        &scripts.fund,
    ]
    .contains(&&new_vault.script_pubkey)
    {
        return Err(err("successor vault script repeats a settlement script"));
    }
    // Top-ups: distinct, not the vault itself, P2TR, above dust.
    let mut seen = vec![old_outpoint];
    let mut topup_total: u128 = 0;
    for (op, prev) in topups {
        if seen.contains(op) {
            return Err(err("top-up inputs repeat an outpoint"));
        }
        seen.push(*op);
        if !is_p2tr(&prev.script_pubkey) || prev.value.to_sat() <= P2TR_DUST_SATS {
            return Err(err("top-up input is not a P2TR output above dust"));
        }
        topup_total += prev.value.to_sat() as u128;
    }
    // Dust shares are not outputs; their sats stay in the change.
    let mut dust = 0u64;
    let mut share = |v: u64| {
        if v > 0 && v <= P2TR_DUST_SATS {
            dust += v;
            0
        } else {
            v
        }
    };
    let (hp_leg, hp_fee, fund) = (share(raw.hp_leg), share(raw.hp_fee), share(raw.fund));
    let outputs_total = new.total_sats() as u128 + hp_leg as u128 + hp_fee as u128 + fund as u128;
    let needed = outputs_total + fee_sats as u128 - old.total_sats() as u128;
    if topup_total < needed {
        return Err(err("top-up underfunds the successor, buffer and fee"));
    }
    let change = topup_total - needed;
    if change > 0 && change <= P2TR_DUST_SATS as u128 {
        return Err(err(
            "dust change: adjust the top-up, nothing burns silently",
        ));
    }
    let change_sats = u64::try_from(change).map_err(|_| err("change past u64"))?;
    let mut output = vec![TxOut {
        value: Amount::from_sat(new.total_sats()),
        script_pubkey: new_vault.script_pubkey,
    }];
    for (v, script) in [
        (hp_leg, &scripts.hp_leg_escrow),
        (hp_fee, &scripts.hp_fee),
        (fund, &scripts.fund),
    ] {
        if v > 0 {
            output.push(TxOut {
                value: Amount::from_sat(v),
                script_pubkey: script.clone(),
            });
        }
    }
    if change_sats > 0 {
        output.push(TxOut {
            value: Amount::from_sat(change_sats),
            script_pubkey: change_script.clone(),
        });
    }
    let mut input = vec![TxIn {
        previous_output: old_outpoint,
        script_sig: ScriptBuf::new(),
        sequence: Sequence(0xFFFF_FFFE),
        witness: Default::default(),
    }];
    input.extend(topups.iter().map(|(op, _)| TxIn {
        previous_output: *op,
        script_sig: ScriptBuf::new(),
        sequence: Sequence(0xFFFF_FFFE),
        witness: Default::default(),
    }));
    Ok(BufferedRoll {
        tx: Transaction {
            version: Version(2),
            lock_time: LockTime::from_consensus(0),
            input,
            output,
        },
        topup_needed_sats: u64::try_from(needed).map_err(|_| err("top-up past u64"))?,
        change_sats,
        dust_to_change_sats: dust,
        hp_leg_sats: hp_leg,
        hp_fee_sats: hp_fee,
        fund_sats: fund,
    })
}

/// BIP-342 sighash for the vault input (input 0) of a multi-input
/// roll. `guarded::sighash_v2` commits to one prevout and is wrong
/// the moment a top-up exists; this commits to all of them, in input
/// order, and refuses a count mismatch.
pub fn sighash_buffered_roll(
    tx: &Transaction,
    prevouts: &[TxOut],
    leaf: &ScriptBuf,
) -> Result<[u8; 32], TxError> {
    if prevouts.len() != tx.input.len() {
        return Err(err("prevout count does not match the roll inputs"));
    }
    let refs: Vec<&TxOut> = prevouts.iter().collect();
    let mut cache = SighashCache::new(tx);
    let h = cache
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&refs),
            TapLeafHash::from_script(leaf, LeafVersion::TapScript),
            TapSighashType::Default,
        )
        .map_err(|e| err(format!("sighash: {e}")))?;
    Ok(*h.as_byte_array())
}

/// BIP-341 key-path sighash for one top-up input of a multi-input
/// roll, so the funder's wallet signs exactly the computed
/// transaction instead of re-deriving a sighash beside it. Input 0
/// is the guarded vault -- a script-path spend with its own sighash
/// ([`sighash_buffered_roll`]) -- and is refused here, as are an
/// index past the inputs and a prevout count mismatch. Like the
/// vault sighash this commits to every prevout in input order and to
/// every output: a top-up signature made for one roll authorizes no
/// other amounts, and a roll whose prevouts were mis-stated by one
/// satoshi does not verify (both judged by Bitcoin Core in
/// `prototype/regtest/rehearse_buffered_roll.py`). Secret-free: the
/// tweak and the signature stay in the funder's wallet, and this
/// helper assumes the key-path-only P2TR top-ups
/// [`roll_tx_buffered`] requires -- a script-tree top-up is not a
/// shape that builder can tell apart from its scriptPubKey, and its
/// wallet must not use this sighash.
pub fn sighash_buffered_roll_topup(
    tx: &Transaction,
    prevouts: &[TxOut],
    input_index: usize,
) -> Result<[u8; 32], TxError> {
    if prevouts.len() != tx.input.len() {
        return Err(err("prevout count does not match the roll inputs"));
    }
    if input_index == 0 {
        return Err(err(
            "input 0 is the guarded vault: script path, not a key-path top-up",
        ));
    }
    if input_index >= tx.input.len() {
        return Err(err("top-up index past the roll inputs"));
    }
    let refs: Vec<&TxOut> = prevouts.iter().collect();
    crate::tx::cet_sighash_input(tx, &refs, input_index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guarded::tests::{fixture, outpoint, secret};
    use crate::guarded::{
        assemble_witness, escrow_output, hp_leg_escrow_output, outcome_for_price_v2, sighash_v2,
        sign_plain, OUTCOME_V2_COUNT,
    };
    use bitcoin::hashes::{sha256d, Hash};

    const FEE: u64 = 1_000;

    fn canonical() -> (BufferedTerms, GuardSet, SettlementScripts) {
        let (t, set) = fixture();
        // Reference rate only: 3%/yr, 7 days. 6,393 sats, the Python
        // stability_buffer_sats(11_111_111, 300, 7).
        let buffer = stability_buffer_sats(t.collateral_sats, 300, 7).unwrap();
        assert_eq!(buffer, 6_393);
        let bt = BufferedTerms::new(t, buffer).unwrap();
        (bt.clone(), set.clone(), scripts(&bt, &set))
    }
    fn scripts(bt: &BufferedTerms, set: &GuardSet) -> SettlementScripts {
        let lock = (bt.terms.maturity + 180 * 86_400) as u32;
        let (holder, _) = escrow_output(&bt.terms, set, lock).unwrap();
        let (hp_leg, _) = hp_leg_escrow_output(&bt.terms, set, lock).unwrap();
        // Fund script: a deterministic test key's P2TR. Custody is
        // open (item 9); the test wires an output, not a custodian.
        let fund_key = secp256k1::PublicKey::from_secret_key(&Secp256k1::new(), &secret(40));
        SettlementScripts {
            holder_escrow: holder.script_pubkey,
            hp_leg_escrow: hp_leg.script_pubkey,
            hp_fee: crate::tx::payout_script_pubkey(&bt.terms.hp_pubkey).unwrap(),
            fund: crate::tx::payout_script_pubkey(&fund_key.serialize()).unwrap(),
        }
    }
    fn prevout(bt: &BufferedTerms, set: &GuardSet) -> TxOut {
        TxOut {
            value: Amount::from_sat(bt.total_sats()),
            script_pubkey: guarded_vault(&bt.terms, set).unwrap().script_pubkey,
        }
    }
    fn sign_guarded_input(tx: &mut Transaction, bt: &BufferedTerms, set: &GuardSet, prev: &TxOut) {
        let v = guarded_vault(&bt.terms, set).unwrap();
        let h = sighash_v2(tx, prev, &v.leaf).unwrap();
        let mut guards: [Option<[u8; 64]>; 7] = [None; 7];
        for i in 0..5 {
            guards[i] = Some(sign_plain(&secret(10 + i as u8), &h, [60 + i as u8; 32]));
        }
        assemble_witness(
            tx,
            &v,
            sign_plain(&secret(1), &h, [1u8; 32]),
            sign_plain(&secret(2), &h, [2u8; 32]),
            &guards,
        )
        .unwrap();
    }

    /// Independent oracle: vectors printed by the Python reference
    /// (`simulate.cet_payout_sats(1_000_000, 9_000_000, p,
    /// network_fee_sats=1240, buffer_sats=6393)`, 2026-12-17), not
    /// re-derived from the Rust formula. (price, holder, hp_leg,
    /// hp_fee, fund, shortfall)
    const PYTHON_VECTORS: [(u64, u64, u64, u64, u64, u128); 6] = [
        (3_600_000, 22_227_375, 0, 0, 0, 5_550_402),
        (4_500_000, 22_222_222, 0, 4_123, 1_030, 0),
        (8_100_000, 12_345_679, 9_875_303, 5_115, 1_278, 0),
        (9_000_000, 11_111_111, 11_109_871, 5_115, 1_278, 0),
        (9_900_000, 10_101_010, 12_119_972, 5_115, 1_278, 0),
        (72_000_000, 1_388_888, 20_832_094, 5_115, 1_278, 0),
    ];

    #[test]
    fn waterfall_matches_the_python_reference_bit_for_bit() {
        let (bt, _, _) = canonical();
        assert_eq!(bt.total_sats(), 22_228_615);
        for (p, holder, leg, fee, fund, short) in PYTHON_VECTORS {
            let r = buffered_payout_at_price(&bt, p, FEE + ANCHOR_SATS).unwrap();
            assert_eq!(
                (
                    r.holder_sats,
                    r.hp_leg_sats,
                    r.hp_fee_sats,
                    r.fund_sats,
                    r.shortfall_sats
                ),
                (holder, leg, fee, fund, short),
                "price {p}"
            );
            assert_eq!(r.dust_folded_sats, 0, "canonical shares clear dust at {p}");
        }
        assert_eq!(stability_buffer_sats(0, 300, 7), None);
        assert_eq!(stability_buffer_sats(11_111_111, 300, 0), None);
        assert_eq!(stability_buffer_sats(11_111_111, 0, 7), Some(0));
    }

    #[test]
    fn all_603_cets_conserve_in_the_built_transactions() {
        // Enumeration over real transactions: outputs + fee == the
        // prevout, every non-anchor output above dust, scripts in
        // the declared order. The formula is not consulted.
        let (bt, set, s) = canonical();
        let prev = prevout(&bt, &set);
        let mut shapes = std::collections::BTreeMap::new();
        let mut txids = std::collections::BTreeSet::new();
        for i in 0..OUTCOME_V2_COUNT {
            let o = outcome_v2(&bt.terms, i).unwrap();
            let tx = cet_tx_buffered(&bt, &set, outpoint(), &prev, &o, &s, FEE).unwrap();
            let outs: u64 = tx.output.iter().map(|x| x.value.to_sat()).sum();
            assert_eq!(outs + FEE, prev.value.to_sat(), "outcome {i}");
            assert_eq!(tx.output[0].script_pubkey, s.holder_escrow);
            assert_eq!(tx.output.last().unwrap().script_pubkey, anchor_script());
            assert_eq!(tx.output.last().unwrap().value.to_sat(), ANCHOR_SATS);
            for x in &tx.output[..tx.output.len() - 1] {
                assert!(
                    x.value.to_sat() > P2TR_DUST_SATS,
                    "dust output, outcome {i}"
                );
            }
            *shapes.entry(tx.output.len()).or_insert(0usize) += 1;
            txids.insert(tx.compute_txid());
        }
        // Tail-low 2 outputs, the floor step 4 (no HP leg), the
        // other 601 outcomes all five.
        assert_eq!(shapes, [(2, 1), (4, 1), (5, 601)].into_iter().collect());
        // Tail-low is holder + anchor; the floor step still pays the
        // buffer out; that gap is the declared discontinuity.
        let tail = buffered_cet_payout(&bt, &outcome_v2(&bt.terms, 0).unwrap(), FEE).unwrap();
        let floor = buffered_cet_payout(&bt, &outcome_v2(&bt.terms, 1).unwrap(), FEE).unwrap();
        assert_eq!(
            (
                tail.holder_sats,
                tail.hp_leg_sats,
                tail.hp_fee_sats,
                tail.fund_sats
            ),
            (22_227_375, 0, 0, 0)
        );
        assert_eq!(tail.holder_sats - floor.holder_sats, 5_153);
        assert_eq!(floor.hp_fee_sats + floor.fund_sats, 5_153);
        // 602 distinct transactions, not the unbuffered 601: the
        // tail-low CET (holder takes the buffer too) no longer equals
        // the floor step; only tail-high still equals the 8.0x step.
        // Any authorized-txid set built for a buffered vault must
        // enumerate these, not reuse the unbuffered count.
        assert_eq!(txids.len(), 602);
    }

    #[test]
    fn dust_folds_to_the_holder_never_to_miners() {
        let (t, set) = fixture();
        // 100-sat buffer: Python raw split is hp_fee 80 / fund 20,
        // both dust. The CET pays them to the holder, reported.
        let bt = BufferedTerms::new(t.clone(), 100).unwrap();
        let p = buffered_payout_at_price(&bt, 9_000_000, FEE + ANCHOR_SATS).unwrap();
        assert_eq!(
            (
                p.holder_sats,
                p.hp_fee_sats,
                p.fund_sats,
                p.dust_folded_sats
            ),
            (11_111_211, 0, 0, 100)
        );
        // Zero buffer settles: holder + HP leg only, exact.
        let bt0 = BufferedTerms::new(t.clone(), 0).unwrap();
        let s = scripts(&bt0, &set);
        let o = outcome_for_price_v2(&t, 9_900_000).unwrap();
        let tx =
            cet_tx_buffered(&bt0, &set, outpoint(), &prevout(&bt0, &set), &o, &s, FEE).unwrap();
        assert_eq!(tx.output.len(), 3);
        assert_eq!(
            tx.output.iter().map(|x| x.value.to_sat()).sum::<u64>() + FEE,
            bt0.total_sats()
        );
        // Fund dust threshold, pinned: 1,654 folds, 1,655 pays 331.
        for (buffer, fund) in [(1_654u64, 0u64), (MIN_BUFFER_PAID_FOR_FUND_SATS, 331)] {
            let bt = BufferedTerms::new(t.clone(), buffer).unwrap();
            let p = buffered_payout_at_price(&bt, 9_000_000, FEE + ANCHOR_SATS).unwrap();
            assert_eq!(p.fund_sats, fund, "buffer {buffer}");
        }
        // At the reference rate that is a minimum vault: the smallest
        // per-side collateral whose 7-day 3% buffer pays the fund.
        let mut c = 1u64;
        while stability_buffer_sats(c, 300, 7).unwrap() < MIN_BUFFER_PAID_FOR_FUND_SATS {
            c += 1_000;
        }
        while stability_buffer_sats(c - 1, 300, 7).unwrap() >= MIN_BUFFER_PAID_FOR_FUND_SATS {
            c -= 1;
        }
        assert_eq!(c, 2_874_810);
        assert_eq!(stability_buffer_sats(c, 300, 7), Some(1_655));
        assert!(stability_buffer_sats(c - 1, 300, 7).unwrap() < 1_655);
        // HP leg dust near the floor folds too, conservation intact.
        let (bt, _, _) = canonical();
        let mut found = false;
        let mut price = 4_500_000u64;
        while price < 4_600_000 {
            let p = buffered_payout_at_price(&bt, price, FEE + ANCHOR_SATS).unwrap();
            assert_eq!(
                p.holder_sats + p.hp_leg_sats + p.hp_fee_sats + p.fund_sats + FEE + ANCHOR_SATS,
                bt.total_sats()
            );
            if p.dust_folded_sats > 0 {
                found = true;
            }
            price += 137;
        }
        assert!(found, "the sweep must cross a dust HP leg");
    }

    #[test]
    fn adversarial_inputs_are_refused_by_name() {
        let (bt, set, s) = canonical();
        let prev = prevout(&bt, &set);
        let o = outcome_for_price_v2(&bt.terms, 9_900_000).unwrap();
        // Invented but conserving outcome under a real index.
        let mut fake = o;
        fake.user_sats += 1_000_000;
        fake.hp_sats -= 1_000_000;
        assert!(cet_tx_buffered(&bt, &set, outpoint(), &prev, &fake, &s, FEE).is_err());
        // Unbuffered prevout (2C) against buffered terms, and 1 sat off.
        for v in [
            bt.terms.total_sats(),
            bt.total_sats() - 1,
            bt.total_sats() + 1,
        ] {
            let bad = TxOut {
                value: Amount::from_sat(v),
                ..prev.clone()
            };
            assert!(cet_tx_buffered(&bt, &set, outpoint(), &bad, &o, &s, FEE).is_err());
        }
        // Fund script quietly equal to the HP fee script; non-P2TR fund.
        let mut dup = s.clone();
        dup.fund = dup.hp_fee.clone();
        assert!(cet_tx_buffered(&bt, &set, outpoint(), &prev, &o, &dup, FEE).is_err());
        let mut op_return = s.clone();
        op_return.fund = ScriptBuf::from_bytes(vec![0x6a]);
        assert!(cet_tx_buffered(&bt, &set, outpoint(), &prev, &o, &op_return, FEE).is_err());
        // Fee consuming the vault; zero price; edited collateral.
        assert!(cet_tx_buffered(&bt, &set, outpoint(), &prev, &o, &s, bt.total_sats()).is_err());
        assert!(buffered_payout_at_price(&bt, 0, FEE).is_err());
        let mut edited = bt.clone();
        edited.terms.collateral_sats /= 10;
        assert!(buffered_payout_at_price(&edited, 9_000_000, FEE).is_err());
        // Buffer past the money supply.
        assert!(BufferedTerms::new(bt.terms.clone(), u64::MAX / 2).is_err());
    }

    #[test]
    fn buffer_is_inside_the_signed_terms_and_outcome() {
        let (bt, set, _) = canonical();
        let end = bt.terms.created_at - 60;
        let att = P0Attestation {
            p0_cents: bt.terms.p0_cents,
            window_end: end,
            signature: sign_plain(&secret(20), &p0_message_buffered(&set, &bt, end), [9u8; 32]),
        };
        assert!(verify_p0_buffered(&set, &bt, &att).is_ok());
        // One satoshi of buffer changed after signing: refused.
        let mut other = bt.clone();
        other.buffer_sats += 1;
        assert!(verify_p0_buffered(&set, &other, &att).is_err());
        // The unbuffered v2 attestation does not validate here.
        let v2 = P0Attestation {
            signature: sign_plain(
                &secret(20),
                &crate::guarded::p0_message(&set, &bt.terms, end),
                [9u8; 32],
            ),
            ..att
        };
        assert!(verify_p0_buffered(&set, &bt, &v2).is_err());
        let o = outcome_v2(&bt.terms, 100).unwrap();
        assert_ne!(
            outcome_message_buffered(&bt, &set, &o),
            outcome_message_buffered(&other, &set, &o)
        );
        assert_ne!(
            outcome_message_buffered(&bt, &set, &o),
            crate::guarded::outcome_message_v2(&bt.terms, &set, &o)
        );
    }

    #[test]
    fn weights_are_measured_on_signed_transactions() {
        let (bt, set, s) = canonical();
        let prev = prevout(&bt, &set);
        // Normal CET, five outputs, five guard signatures.
        let o = outcome_for_price_v2(&bt.terms, 9_900_000).unwrap();
        let mut cet = cet_tx_buffered(&bt, &set, outpoint(), &prev, &o, &s, FEE).unwrap();
        assert_eq!(cet.output.len(), 5);
        sign_guarded_input(&mut cet, &bt, &set, &prev);
        // Tail-low CET: holder + anchor.
        let mut tail = cet_tx_buffered(
            &bt,
            &set,
            outpoint(),
            &prev,
            &outcome_v2(&bt.terms, 0).unwrap(),
            &s,
            FEE,
        )
        .unwrap();
        sign_guarded_input(&mut tail, &bt, &set, &prev);
        // Refund at 0.40x (holder takes collateral then buffer) and
        // at the peg (five outputs).
        let lock = (bt.terms.maturity + 7 * 86_400) as u32;
        let mut crash =
            refund_tx_buffered(&bt, &set, outpoint(), &prev, 3_600_000, &s, FEE, lock).unwrap();
        assert_eq!(crash.output.len(), 2);
        sign_guarded_input(&mut crash, &bt, &set, &prev);
        let mut peg =
            refund_tx_buffered(&bt, &set, outpoint(), &prev, 9_000_000, &s, FEE, lock).unwrap();
        sign_guarded_input(&mut peg, &bt, &set, &prev);
        assert_eq!((cet.vsize(), cet.weight().to_wu()), (438, 1750));
        assert_eq!((tail.vsize(), tail.weight().to_wu()), (309, 1234));
        assert_eq!((crash.vsize(), peg.vsize()), (309, 438));
    }

    fn successor(bt: &BufferedTerms, price: u64) -> BufferedTerms {
        // Fresh party keys per roll (AUD-20 shape): secrets 3 and 4.
        let secp = Secp256k1::new();
        let u = secp256k1::PublicKey::from_secret_key(&secp, &secret(3)).serialize();
        let h = secp256k1::PublicKey::from_secret_key(&secp, &secret(4)).serialize();
        let t = VaultTerms::new(u, h, price, bt.terms.mint_cents, bt.terms.maturity).unwrap();
        let buffer = stability_buffer_sats(t.collateral_sats, 300, 7).unwrap();
        BufferedTerms::new(t, buffer).unwrap()
    }
    fn topup(v: u64, script: &ScriptBuf, n: u8) -> (OutPoint, TxOut) {
        (
            OutPoint {
                txid: bitcoin::Txid::from_raw_hash(sha256d::Hash::from_byte_array([n; 32])),
                vout: 1,
            },
            TxOut {
                value: Amount::from_sat(v),
                script_pubkey: script.clone(),
            },
        )
    }

    #[test]
    fn roll_computes_amounts_and_refuses_what_cannot_roll() {
        let (bt, set, s) = canonical();
        let prev = prevout(&bt, &set);
        let price = 9_900_000u64; // +10%
        let new = successor(&bt, price);
        let funder = s.hp_fee.clone();
        // Exact top-up first, discovered by refusing an empty one.
        assert!(roll_tx_buffered(
            &bt,
            &new,
            &set,
            outpoint(),
            &prev,
            price,
            &s,
            &[],
            &funder,
            FEE
        )
        .is_err());
        let probe = roll_tx_buffered(
            &bt,
            &new,
            &set,
            outpoint(),
            &prev,
            price,
            &s,
            &[topup(50_000_000, &funder, 8)],
            &funder,
            FEE,
        )
        .unwrap();
        assert_eq!(
            (
                probe.hp_leg_sats,
                probe.hp_fee_sats,
                probe.fund_sats,
                new.total_sats()
            ),
            (12_121_212, 5_115, 1_278, 20_207_832)
        );
        // Independent account: new HP collateral + new buffer + fee.
        assert_eq!(
            probe.topup_needed_sats,
            new.terms.collateral_sats + new.buffer_sats + FEE
        );
        assert_eq!(probe.dust_to_change_sats, 0);
        // Conservation over the real transaction.
        let ins = bt.total_sats() + 50_000_000;
        let outs: u64 = probe.tx.output.iter().map(|x| x.value.to_sat()).sum();
        assert_eq!(outs + FEE, ins);
        assert_eq!(probe.tx.output[0].value.to_sat(), new.total_sats());
        assert_eq!(probe.tx.output[1].script_pubkey, s.hp_leg_escrow);
        // Exact top-up: no change output. Dust change: refused.
        let exact = roll_tx_buffered(
            &bt,
            &new,
            &set,
            outpoint(),
            &prev,
            price,
            &s,
            &[topup(probe.topup_needed_sats, &funder, 8)],
            &funder,
            FEE,
        )
        .unwrap();
        assert_eq!((exact.change_sats, exact.tx.output.len()), (0, 4));
        assert!(roll_tx_buffered(
            &bt,
            &new,
            &set,
            outpoint(),
            &prev,
            price,
            &s,
            &[topup(probe.topup_needed_sats + 330, &funder, 8)],
            &funder,
            FEE
        )
        .is_err());
        // Repeated top-up outpoint, and the vault as its own top-up.
        let t1 = topup(50_000_000, &funder, 8);
        assert!(roll_tx_buffered(
            &bt,
            &new,
            &set,
            outpoint(),
            &prev,
            price,
            &s,
            &[t1.clone(), t1],
            &funder,
            FEE
        )
        .is_err());
        assert!(roll_tx_buffered(
            &bt,
            &new,
            &set,
            outpoint(),
            &prev,
            price,
            &s,
            &[(outpoint(), prev.clone())],
            &funder,
            FEE
        )
        .is_err());
        // Successor priced elsewhere; short holder in a deep crash.
        let wrong = successor(&bt, 9_000_000);
        assert!(roll_tx_buffered(
            &bt,
            &wrong,
            &set,
            outpoint(),
            &prev,
            price,
            &s,
            &[topup(50_000_000, &funder, 8)],
            &funder,
            FEE
        )
        .is_err());
        let crash_new = successor(&bt, 3_600_000);
        assert!(roll_tx_buffered(
            &bt,
            &crash_new,
            &set,
            outpoint(),
            &prev,
            3_600_000,
            &s,
            &[topup(90_000_000, &funder, 8)],
            &funder,
            FEE
        )
        .is_err());
        // Vault-input sighash commits to all prevouts; count checked.
        let v = guarded_vault(&bt.terms, &set).unwrap();
        let prevouts = [prev.clone(), topup(50_000_000, &funder, 8).1];
        let h = sighash_buffered_roll(&probe.tx, &prevouts, &v.leaf).unwrap();
        assert_ne!(
            h,
            sighash_v2(&probe.tx, &prev, &v.leaf).unwrap_or([0u8; 32])
        );
        assert!(sighash_buffered_roll(&probe.tx, &prevouts[..1], &v.leaf).is_err());
        // Weight with the guarded witness real and a 64-byte P2TR
        // key-path witness item for the top-up (exact size; the
        // funder's signature itself is not produced here).
        let mut tx = probe.tx.clone();
        let mut guards: [Option<[u8; 64]>; 7] = [None; 7];
        for i in 0..5 {
            guards[i] = Some(sign_plain(&secret(10 + i as u8), &h, [60 + i as u8; 32]));
        }
        assemble_witness(
            &mut tx,
            &v,
            sign_plain(&secret(1), &h, [1u8; 32]),
            sign_plain(&secret(2), &h, [2u8; 32]),
            &guards,
        )
        .unwrap();
        tx.input[1].witness = bitcoin::Witness::from_slice(&[[7u8; 64].to_vec()]);
        assert_eq!(
            (tx.vsize(), tx.weight().to_wu(), tx.output.len()),
            (525, 2100, 5)
        );
    }

    #[test]
    fn roll_just_below_the_floor_uses_the_buffer() {
        // 0.4999x: owed past 2C, inside 2C + buffer. The buffer
        // covers the holder, HP leg zero, remainder split fee/fund.
        let (bt, set, s) = canonical();
        let prev = prevout(&bt, &set);
        let price = 4_499_000u64;
        let new = successor(&bt, price);
        let r = roll_tx_buffered(
            &bt,
            &new,
            &set,
            outpoint(),
            &prev,
            price,
            &s,
            &[topup(60_000_000, &s.hp_fee, 9)],
            &s.hp_fee,
            FEE,
        )
        .unwrap();
        // The 290-sat fund share is dust here and stays in the
        // change, reported, not burned.
        assert_eq!(
            (
                r.hp_leg_sats,
                r.hp_fee_sats,
                r.fund_sats,
                r.dust_to_change_sats
            ),
            (0, 1_164, 0, 290)
        );
        let outs: u64 = r.tx.output.iter().map(|x| x.value.to_sat()).sum();
        assert_eq!(outs + FEE, bt.total_sats() + 60_000_000);
    }

    /// The tweaked secret spending a key-path-only payout script,
    /// as the funder's wallet would hold it (same construction the
    /// `tx` funding tests pin). Test-only: the library helper above
    /// is secret-free.
    fn payout_secret(sk: &secp256k1::SecretKey) -> secp256k1::SecretKey {
        let pk = secp256k1::PublicKey::from_secret_key(&Secp256k1::new(), sk);
        let base = if pk.serialize()[0] == 0x02 {
            *sk
        } else {
            sk.negate()
        };
        let xonly: [u8; 32] = pk.serialize()[1..].try_into().unwrap();
        let tweak =
            secp256k1::Scalar::from_be_bytes(crate::tx::tap_tweak(&xonly)).unwrap();
        base.add_tweak(&tweak).unwrap()
    }

    #[test]
    fn topup_sighash_signs_for_real_and_refuses_the_vault_input() {
        // Until 2026-12-17 the only top-up witness in this crate was
        // a 64-byte dummy of the right size: the weight was exact and
        // no funder signature had ever been produced, let alone
        // judged. This test produces one and verifies it under the
        // output key read out of the prevout script itself; the
        // regtest rehearsal then has Bitcoin Core judge it.
        let (bt, set, s) = canonical();
        let prev = prevout(&bt, &set);
        let price = 9_900_000u64;
        let new = successor(&bt, price);
        let topups = [
            topup(6_000_000, &s.hp_fee, 8),
            topup(6_000_000, &s.hp_fee, 9),
        ];
        let r = roll_tx_buffered(
            &bt,
            &new,
            &set,
            outpoint(),
            &prev,
            price,
            &s,
            &topups,
            &s.hp_fee,
            FEE,
        )
        .unwrap();
        assert_eq!(r.tx.input.len(), 3);
        let prevouts = [prev.clone(), topups[0].1.clone(), topups[1].1.clone()];
        // The vault input, an index past the end, and a short
        // prevout list are refused by name.
        assert!(sighash_buffered_roll_topup(&r.tx, &prevouts, 0).is_err());
        assert!(sighash_buffered_roll_topup(&r.tx, &prevouts, 3).is_err());
        assert!(sighash_buffered_roll_topup(&r.tx, &prevouts[..2], 1).is_err());
        let h1 = sighash_buffered_roll_topup(&r.tx, &prevouts, 1).unwrap();
        let h2 = sighash_buffered_roll_topup(&r.tx, &prevouts, 2).unwrap();
        assert_ne!(h1, h2, "each top-up signs its own input");
        // One satoshi mis-stated in the vault prevout, or moved from
        // the successor to the change, is a different message.
        let mut wrong = prevouts.clone();
        wrong[0].value = Amount::from_sat(prev.value.to_sat() + 1);
        assert_ne!(h1, sighash_buffered_roll_topup(&r.tx, &wrong, 1).unwrap());
        let mut stolen = r.tx.clone();
        let buffer = new.buffer_sats;
        stolen.output[0].value =
            Amount::from_sat(stolen.output[0].value.to_sat() - buffer);
        let last = stolen.output.len() - 1;
        stolen.output[last].value =
            Amount::from_sat(stolen.output[last].value.to_sat() + buffer);
        assert_ne!(
            h1,
            sighash_buffered_roll_topup(&stolen, &prevouts, 1).unwrap()
        );
        // A real signature by the top-up owner (the HP of record,
        // secret 2) verifies under the x-only key in the prevout
        // script; the old dummy witness does not.
        let secp = Secp256k1::new();
        let keypair =
            secp256k1::Keypair::from_secret_key(&secp, &payout_secret(&secret(2)));
        let sig = secp.sign_schnorr(&h1, &keypair);
        let output_key =
            XOnlyPublicKey::from_byte_array(s.hp_fee.as_bytes()[2..].try_into().unwrap())
                .unwrap();
        assert!(secp.verify_schnorr(&sig, &h1, &output_key).is_ok());
        assert!(secp.verify_schnorr(&sig, &h2, &output_key).is_err());
        let dummy = secp256k1::schnorr::Signature::from_byte_array([7u8; 64]);
        assert!(secp.verify_schnorr(&dummy, &h1, &output_key).is_err());
    }
}

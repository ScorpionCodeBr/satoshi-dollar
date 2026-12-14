//! WP5 rehearsal helper: build the signed two-input CET for a
//! canonical-mint vault ($10,000) at a chosen entry price, settling
//! at the nearest CET grid step to a chosen attested price, so a
//! local regtest node can validate and confirm the full WP5 roll
//! chain ($90,000 -> $117,000 -> $81,000) before any Signet faucet
//! coins exist.
//!
//! TEST KEYS ONLY: user secret 1, HP secret 2, oracle secret 3 —
//! the same public, worthless keys as the unit tests. The oracle
//! event nonce secret is derived deterministically from the vault
//! id (test only; a real oracle uses fresh secret randomness per
//! event and never reuses a nonce). Never use this binary with real
//! keys, on mainnet, or with real funds. It refuses to emit a
//! mainnet address; regtest and Signet only.
//!
//! Usage:
//!   regtest_cet address <regtest|signet> <p0_cents> <p1_cents>
//!       Print the vault funding address, collateral per side, the
//!       nearest CET grid step to p1 and its payout split, and the
//!       two payout addresses, as key=value lines.
//!   regtest_cet cet <p0_cents> <p1_cents> <user_txid> <user_vout>
//!                   <hp_txid> <hp_vout> <fee_sats> [--wrong-outcome]
//!       Adaptor-sign the two-input CET spending those funding
//!       outpoints under the outcome adaptor point for the attested
//!       price step, adapt both signatures with the oracle's
//!       attestation scalar (or a neighbouring step's attestation,
//!       for the negative control), attach the key-path witnesses,
//!       and print the raw transaction hex. MuSig2 nonce seeds are
//!       fresh OS randomness per run.
//!   regtest_cet refund <p0_cents> <user_txid> <user_vout>
//!                      <hp_txid> <hp_vout> <locktime_height>
//!                      <fee_per_side_sats> <current_height> <now>
//!       Co-sign the timeout refund (spec sections 4.3/5.5) for the
//!       vault at p0 spending those funding outpoints: plain MuSig2,
//!       no oracle secret, each side back C minus its fee share,
//!       valid only after the locktime height. Print the raw
//!       transaction hex. MuSig2 nonce seeds are fresh OS randomness
//!       per run. `current_height`/`now` are the chain clock the
//!       locktime is validated against (maturity + 7 days, spec
//!       section 4.3); the rehearsal compresses that wait into a
//!       few regtest blocks and passes the matching clock.
//!   regtest_cet partial-refund <p0_cents> <user|hp> <txid> <vout>
//!                      <locktime_height> <fee_sats>
//!                      <current_height> <now>
//!       Co-sign one side's partial-funding refund (spec section 3
//!       failure mode): spends only that side's funding output,
//!       returns C minus the fee to that side, valid only after
//!       the locktime. This is the exit when the counterparty
//!       never funded — the joint refund and the CETs spend a
//!       second UTXO that does not exist.

use std::io::Read;
use std::process::ExitCode;
use std::str::FromStr;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Address, Network, OutPoint, Txid, Witness};
use satd_vault::cet::{cet_for_price, cet_payout};
use satd_vault::oracle::{adaptation_secret, announce, attest, outcome_message};
use satd_vault::tx::{
    complete_signed_partial_refund, complete_signed_refund, payout_script_pubkey,
    side_funding_txout, sign_cet_tx_adaptor_two_inputs, sign_partial_refund_tx,
    sign_refund_tx_two_inputs, vault_funding_address, VaultSide,
};
use satd_vault::{adapt_cet_signature, VaultTerms};
use secp256k1::{PublicKey, Secp256k1, SecretKey};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn secret(byte: u8) -> SecretKey {
    let mut b = [0u8; 32];
    b[31] = byte;
    SecretKey::from_byte_array(b).expect("valid test secret")
}

fn pubkey_of(sk: &SecretKey) -> PublicKey {
    PublicKey::from_secret_key(&Secp256k1::new(), sk)
}

/// Canonical mint ($10,000) at the chosen entry price.
fn terms_at(p0_cents: u64) -> Result<VaultTerms, String> {
    VaultTerms::new(
        pubkey_of(&secret(1)).serialize(),
        pubkey_of(&secret(2)).serialize(),
        p0_cents,
        1_000_000,
        1_700_000_000,
    )
    .map_err(|e| e.to_string())
}

fn parse_cents(s: &str, what: &str) -> Result<u64, String> {
    s.parse::<u64>()
        .map_err(|e| format!("bad {what} {s:?}: {e}"))
}

/// Test-only oracle event nonce secret, derived from the vault id
/// so each rehearsal leg announces a distinct nonce. A real oracle
/// generates this with secret randomness and attests one outcome.
fn oracle_nonce_secret(terms: &VaultTerms) -> SecretKey {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"SATD-TEST-ORACLE-NONCE-v1");
    hasher.update(terms.vault_id);
    let bytes: [u8; 32] = hasher.finalize().into();
    SecretKey::from_byte_array(bytes).expect("derived nonce is a valid secret")
}

fn fresh_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .expect("open /dev/urandom")
        .read_exact(&mut seed)
        .expect("read /dev/urandom");
    seed
}

/// Satoshis a built transaction actually pays to one party's payout
/// script (0 when that output is omitted, e.g. the HP output at the
/// floor CET). Printed splits come from the transaction itself,
/// never from re-doing the fee arithmetic beside it: the waterfall
/// (fee from the HP share, dust remainder folded into the fee, any
/// excess from the user) makes `hp_sats - fee_sats` wrong exactly
/// where it matters — at the floor it underflowed and panicked
/// after half the output was already printed.
fn paid_sats(tx: &bitcoin::Transaction, secret_byte: u8) -> Result<u64, String> {
    let script = payout_script_pubkey(&pubkey_of(&secret(secret_byte)).serialize())
        .map_err(|e| e.to_string())?;
    Ok(tx
        .output
        .iter()
        .filter(|out| out.script_pubkey == script)
        .map(|out| out.value.to_sat())
        .sum())
}

fn cmd_address(args: &[String]) -> Result<(), String> {
    if args.len() != 3 {
        return Err("usage: address <regtest|signet> <p0_cents> <p1_cents>".into());
    }
    let network = match args[0].as_str() {
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        other => {
            return Err(format!(
                "refusing network {other:?}: regtest or signet only"
            ))
        }
    };
    let p0_cents = parse_cents(&args[1], "p0_cents")?;
    let p1_cents = parse_cents(&args[2], "p1_cents")?;
    let terms = terms_at(p0_cents)?;
    let address = vault_funding_address(&terms, network).map_err(|e| e.to_string())?;
    // The CET that settles the attested price is the nearest grid
    // step, which is not always the attested price itself: at
    // P0 $117,000 an attested $81,000 settles on the $80,730 step.
    let payout = cet_for_price(&terms, p1_cents)
        .ok_or_else(|| format!("no CET exists for price {p1_cents} cents"))?;
    let user_payout = Address::from_script(
        &payout_script_pubkey(&pubkey_of(&secret(1)).serialize()).map_err(|e| e.to_string())?,
        network,
    )
    .map_err(|e| e.to_string())?;
    let hp_payout = Address::from_script(
        &payout_script_pubkey(&pubkey_of(&secret(2)).serialize()).map_err(|e| e.to_string())?,
        network,
    )
    .map_err(|e| e.to_string())?;
    println!("vault_address={address}");
    println!("collateral_sats={}", terms.collateral_sats);
    println!("cet_step={}", payout.step);
    println!("cet_price_cents={}", payout.price_cents);
    println!("cet_user_sats={}", payout.user_sats);
    println!("cet_hp_sats={}", payout.hp_sats);
    println!("user_payout_address={user_payout}");
    println!("hp_payout_address={hp_payout}");
    Ok(())
}

fn parse_outpoint(txid: &str, vout: &str) -> Result<OutPoint, String> {
    Ok(OutPoint::new(
        Txid::from_str(txid).map_err(|e| format!("bad txid {txid:?}: {e}"))?,
        vout.parse::<u32>()
            .map_err(|e| format!("bad vout {vout:?}: {e}"))?,
    ))
}

fn cmd_refund(args: &[String]) -> Result<(), String> {
    if args.len() != 9 {
        return Err("usage: refund <p0_cents> <user_txid> <user_vout> \
             <hp_txid> <hp_vout> <locktime_height> <fee_per_side_sats> \
             <current_height> <now>"
            .into());
    }
    let p0_cents = parse_cents(&args[0], "p0_cents")?;
    let user_outpoint = parse_outpoint(&args[1], &args[2])?;
    let hp_outpoint = parse_outpoint(&args[3], &args[4])?;
    let locktime: u32 = args[5]
        .parse()
        .map_err(|e| format!("bad locktime_height {:?}: {e}", args[5]))?;
    let fee_per_side: u64 = args[6]
        .parse()
        .map_err(|e| format!("bad fee_per_side_sats {:?}: {e}", args[6]))?;
    let current_height: u32 = args[7]
        .parse()
        .map_err(|e| format!("bad current_height {:?}: {e}", args[7]))?;
    let now: u64 = args[8]
        .parse()
        .map_err(|e| format!("bad now {:?}: {e}", args[8]))?;

    let terms = terms_at(p0_cents)?;
    let side = side_funding_txout(&terms).map_err(|e| e.to_string())?;

    let refund = sign_refund_tx_two_inputs(
        &secret(1),
        &secret(2),
        &terms,
        user_outpoint,
        hp_outpoint,
        [&side, &side],
        locktime,
        fee_per_side,
        fee_per_side,
        current_height,
        now,
        [fresh_seed(), fresh_seed()],
        [fresh_seed(), fresh_seed()],
    )
    .map_err(|e| e.to_string())?;
    // Complete through the library gate: the received refund is
    // re-verified (outpoints, locktime, fees, both signatures)
    // before any witness is attached.
    let tx = complete_signed_refund(
        &refund,
        &terms,
        &pubkey_of(&secret(1)),
        &pubkey_of(&secret(2)),
        user_outpoint,
        hp_outpoint,
        [&side, &side],
        locktime,
        fee_per_side,
        fee_per_side,
    )
    .map_err(|e| e.to_string())?;

    let refund_user_sats = paid_sats(&tx, 1)?;
    let refund_hp_sats = paid_sats(&tx, 2)?;
    println!("refund_txid={}", tx.compute_txid());
    println!("refund_vsize={}", tx.vsize());
    println!("refund_locktime={locktime}");
    println!("refund_user_sats={refund_user_sats}");
    println!("refund_hp_sats={refund_hp_sats}");
    println!(
        "refund_fee_sats={}",
        2 * terms.collateral_sats - refund_user_sats - refund_hp_sats
    );
    println!("refund_hex={}", serialize_hex(&tx));
    Ok(())
}

fn cmd_partial_refund(args: &[String]) -> Result<(), String> {
    if args.len() != 8 {
        return Err("usage: partial-refund <p0_cents> <user|hp> <txid> <vout> \
             <locktime_height> <fee_sats> <current_height> <now>"
            .into());
    }
    let p0_cents = parse_cents(&args[0], "p0_cents")?;
    let side = match args[1].as_str() {
        "user" => VaultSide::User,
        "hp" => VaultSide::Hp,
        other => return Err(format!("bad side {other:?}: user or hp")),
    };
    let outpoint = parse_outpoint(&args[2], &args[3])?;
    let locktime: u32 = args[4]
        .parse()
        .map_err(|e| format!("bad locktime_height {:?}: {e}", args[4]))?;
    let fee_sats: u64 = args[5]
        .parse()
        .map_err(|e| format!("bad fee_sats {:?}: {e}", args[5]))?;
    let current_height: u32 = args[6]
        .parse()
        .map_err(|e| format!("bad current_height {:?}: {e}", args[6]))?;
    let now: u64 = args[7]
        .parse()
        .map_err(|e| format!("bad now {:?}: {e}", args[7]))?;

    let terms = terms_at(p0_cents)?;
    let funding = side_funding_txout(&terms).map_err(|e| e.to_string())?;
    let refund = sign_partial_refund_tx(
        &secret(1),
        &secret(2),
        &terms,
        side,
        outpoint,
        &funding,
        locktime,
        fee_sats,
        current_height,
        now,
        fresh_seed(),
        fresh_seed(),
    )
    .map_err(|e| e.to_string())?;
    // Complete through the library gate, as with the joint refund.
    let tx = complete_signed_partial_refund(
        &refund,
        &terms,
        &pubkey_of(&secret(1)),
        &pubkey_of(&secret(2)),
        side,
        outpoint,
        &funding,
        locktime,
        fee_sats,
    )
    .map_err(|e| e.to_string())?;

    let partial_refund_sats = paid_sats(
        &tx,
        match side {
            VaultSide::User => 1,
            VaultSide::Hp => 2,
        },
    )?;
    println!("partial_refund_txid={}", tx.compute_txid());
    println!("partial_refund_vsize={}", tx.vsize());
    println!("partial_refund_locktime={locktime}");
    println!("partial_refund_sats={partial_refund_sats}");
    println!(
        "partial_refund_fee_sats={}",
        terms.collateral_sats - partial_refund_sats
    );
    println!("partial_refund_hex={}", serialize_hex(&tx));
    Ok(())
}

fn cmd_cet(args: &[String]) -> Result<(), String> {
    // Exact arity: a mistyped --wrong-outcome (or any extra argument)
    // must refuse, not silently build the good CET the operator
    // believes is the negative control.
    let wrong_outcome = match args.len() {
        7 => false,
        8 if args[7] == "--wrong-outcome" => true,
        _ => {
            return Err("usage: cet <p0_cents> <p1_cents> <user_txid> <user_vout> \
                 <hp_txid> <hp_vout> <fee_sats>  [--wrong-outcome]"
                .into())
        }
    };
    let p0_cents = parse_cents(&args[0], "p0_cents")?;
    let p1_cents = parse_cents(&args[1], "p1_cents")?;
    let user_outpoint = parse_outpoint(&args[2], &args[3])?;
    let hp_outpoint = parse_outpoint(&args[4], &args[5])?;
    let fee_sats: u64 = args[6]
        .parse()
        .map_err(|e| format!("bad fee_sats {:?}: {e}", args[6]))?;

    let terms = terms_at(p0_cents)?;
    let side = side_funding_txout(&terms).map_err(|e| e.to_string())?;
    let payout = cet_for_price(&terms, p1_cents)
        .ok_or_else(|| format!("no CET exists for price {p1_cents} cents"))?;

    let nonce_sk = oracle_nonce_secret(&terms);
    let announcement = announce(&secret(3), &nonce_sk);
    let outcome = outcome_message(&terms, &payout);
    let point = announcement
        .adaptor_point(&outcome)
        .map_err(|e| e.to_string())?;

    let (mut tx, sigs) = sign_cet_tx_adaptor_two_inputs(
        &secret(1),
        &secret(2),
        &point,
        &terms,
        &payout,
        user_outpoint,
        hp_outpoint,
        [&side, &side],
        fee_sats,
        [fresh_seed(), fresh_seed()],
        [fresh_seed(), fresh_seed()],
    )
    .map_err(|e| e.to_string())?;

    // The oracle attests this price step; its attestation scalar
    // adapts both inputs. The negative control attests the
    // neighbouring step instead, which must produce witnesses the
    // node rejects. The oracle long-term secret is never revealed.
    let attested_payout = if wrong_outcome {
        let step = if payout.step < 300 {
            payout.step + 1
        } else {
            payout.step - 1
        };
        cet_payout(&terms, step).ok_or("neighbouring CET exists")?
    } else {
        payout
    };
    let attestation = attest(
        &secret(3),
        &nonce_sk,
        &outcome_message(&terms, &attested_payout),
    )
    .map_err(|e| e.to_string())?;
    let adapting_secret = adaptation_secret(&attestation);
    for (input, sig) in tx.input.iter_mut().zip(sigs.iter()) {
        let adapted =
            adapt_cet_signature(sig, &adapting_secret).ok_or("adaptor signature did not adapt")?;
        let sig_bytes = secp256k1::schnorr::Signature::from(adapted.compact()).to_byte_array();
        input.witness = Witness::from_slice(&[sig_bytes]);
    }

    // Net split and effective fee from the built transaction: at
    // the floor the HP output is omitted and the fee comes out of
    // the user's share; a dust HP remainder folds into the fee, so
    // the effective fee exceeds the request. Gross §8 shares are
    // what `address` prints; these are what the chain will pay.
    let cet_user_sats = paid_sats(&tx, 1)?;
    let cet_hp_sats = paid_sats(&tx, 2)?;
    let cet_fee_sats = 2 * terms.collateral_sats - cet_user_sats - cet_hp_sats;
    println!("oracle_xonly={}", hex(&announcement.oracle_xonly));
    println!("oracle_nonce_xonly={}", hex(&announcement.nonce_xonly));
    println!("attestation={}", hex(&attestation));
    println!("cet_txid={}", tx.compute_txid());
    println!("cet_vsize={}", tx.vsize());
    println!("cet_step={}", payout.step);
    println!("cet_price_cents={}", payout.price_cents);
    println!("cet_user_sats={cet_user_sats}");
    println!("cet_hp_sats={cet_hp_sats}");
    println!("cet_fee_sats={cet_fee_sats}");
    println!("cet_hex={}", serialize_hex(&tx));
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("address") => cmd_address(&args[1..]),
        Some("cet") => cmd_cet(&args[1..]),
        Some("refund") => cmd_refund(&args[1..]),
        Some("partial-refund") => cmd_partial_refund(&args[1..]),
        _ => Err(
            "usage: regtest_cet address <regtest|signet> <p0_cents> <p1_cents> | cet ... | refund ... | partial-refund ...".into(),
        ),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

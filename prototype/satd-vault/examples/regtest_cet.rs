//! WP5 rehearsal helper: build the signed two-input CET for the
//! canonical vault (whitepaper section 8, +10% row) so a local
//! regtest node can validate and confirm it end to end before any
//! Signet faucet coins exist.
//!
//! TEST KEYS ONLY: user secret 1, HP secret 2, oracle secret 3 —
//! the same public, worthless keys as the unit tests. Never use
//! this binary with real keys, on mainnet, or with real funds.
//! It refuses to emit a mainnet address; regtest and Signet only.
//!
//! Usage:
//!   regtest_cet address <regtest|signet>
//!       Print the vault funding address, collateral per side, and
//!       the +10% CET payout split as key=value lines.
//!   regtest_cet cet <user_txid> <user_vout> <hp_txid> <hp_vout>
//!                   <fee_sats> [--wrong-oracle]
//!       Adaptor-sign the two-input CET spending those funding
//!       outpoints, adapt both signatures with the oracle secret
//!       (or a wrong secret, for the negative control), attach the
//!       key-path witnesses, and print the raw transaction hex.
//!       Nonce seeds are fresh OS randomness per run.

use std::io::Read;
use std::process::ExitCode;
use std::str::FromStr;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Network, OutPoint, Txid, Witness};
use satd_vault::cet::cet_payout;
use satd_vault::tx::{
    aggregate_internal_key, funding_address, side_funding_txout, sign_cet_tx_adaptor_two_inputs,
};
use satd_vault::{adapt_cet_signature, VaultTerms};
use secp256k1::{PublicKey, Secp256k1, SecretKey};

fn secret(byte: u8) -> SecretKey {
    let mut b = [0u8; 32];
    b[31] = byte;
    SecretKey::from_byte_array(b).expect("valid test secret")
}

fn pubkey_of(sk: &SecretKey) -> PublicKey {
    PublicKey::from_secret_key(&Secp256k1::new(), sk)
}

/// Canonical terms: $10,000 minted at $90,000 (whitepaper section 3).
fn canonical_terms() -> VaultTerms {
    VaultTerms::new(
        pubkey_of(&secret(1)).serialize(),
        pubkey_of(&secret(2)).serialize(),
        9_000_000,
        1_000_000,
        1_700_000_000,
    )
    .expect("canonical terms are valid")
}

fn fresh_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .expect("open /dev/urandom")
        .read_exact(&mut seed)
        .expect("read /dev/urandom");
    seed
}

fn cmd_address(network_name: &str) -> Result<(), String> {
    let network = match network_name {
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        other => return Err(format!("refusing network {other:?}: regtest or signet only")),
    };
    let terms = canonical_terms();
    let internal = aggregate_internal_key(&pubkey_of(&secret(1)), &pubkey_of(&secret(2)))
        .map_err(|e| e.to_string())?;
    let address = funding_address(&internal, network).map_err(|e| e.to_string())?;
    // Step 120 is the +10% section 8 row (11,000 bps of P0).
    let payout = cet_payout(&terms, 120).expect("step 120 exists");
    println!("vault_address={address}");
    println!("collateral_sats={}", terms.collateral_sats);
    println!("cet_step={}", payout.step);
    println!("cet_price_cents={}", payout.price_cents);
    println!("cet_user_sats={}", payout.user_sats);
    println!("cet_hp_sats={}", payout.hp_sats);
    Ok(())
}

fn cmd_cet(args: &[String]) -> Result<(), String> {
    if args.len() < 5 {
        return Err(
            "usage: cet <user_txid> <user_vout> <hp_txid> <hp_vout> <fee_sats> [--wrong-oracle]"
                .into(),
        );
    }
    let wrong_oracle = args.iter().any(|a| a == "--wrong-oracle");
    let parse_outpoint = |txid: &str, vout: &str| -> Result<OutPoint, String> {
        Ok(OutPoint::new(
            Txid::from_str(txid).map_err(|e| format!("bad txid {txid:?}: {e}"))?,
            vout.parse::<u32>()
                .map_err(|e| format!("bad vout {vout:?}: {e}"))?,
        ))
    };
    let user_outpoint = parse_outpoint(&args[0], &args[1])?;
    let hp_outpoint = parse_outpoint(&args[2], &args[3])?;
    let fee_sats: u64 = args[4]
        .parse()
        .map_err(|e| format!("bad fee_sats {:?}: {e}", args[4]))?;

    let terms = canonical_terms();
    let internal = aggregate_internal_key(&pubkey_of(&secret(1)), &pubkey_of(&secret(2)))
        .map_err(|e| e.to_string())?;
    let side = side_funding_txout(&terms, &internal).map_err(|e| e.to_string())?;
    let payout = cet_payout(&terms, 120).expect("step 120 exists");

    let (mut tx, sigs) = sign_cet_tx_adaptor_two_inputs(
        &secret(1),
        &secret(2),
        &secret(3),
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

    // The oracle attestation reveals secret 3; the negative control
    // adapts with secret 4, which must produce witnesses the node
    // rejects.
    let adapting_secret = if wrong_oracle { secret(4) } else { secret(3) };
    for (input, sig) in tx.input.iter_mut().zip(sigs.iter()) {
        let adapted = adapt_cet_signature(sig, &adapting_secret)
            .ok_or("adaptor signature did not adapt")?;
        let sig_bytes =
            secp256k1::schnorr::Signature::from(adapted.compact()).to_byte_array();
        input.witness = Witness::from_slice(&[sig_bytes]);
    }

    println!("cet_txid={}", tx.compute_txid());
    println!("cet_vsize={}", tx.vsize());
    println!("cet_user_sats={}", payout.user_sats);
    println!("cet_hp_sats={}", payout.hp_sats - fee_sats);
    println!("cet_fee_sats={fee_sats}");
    println!("cet_hex={}", serialize_hex(&tx));
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("address") => cmd_address(args.get(1).map(String::as_str).unwrap_or("")),
        Some("cet") => cmd_cet(&args[1..]),
        _ => Err("usage: regtest_cet address <regtest|signet> | cet ...".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

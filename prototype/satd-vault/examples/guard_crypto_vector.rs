//! Independent test vector for the Python guard-signature verifier
//! (`prototype/coverage/guard_crypto.py`), 2026-12-17.
//!
//! The Python verifier re-derives the guarded leaf, the BIP-342
//! tapscript sighash and the musig2 adaptor-signature equation in
//! stdlib Python. None of that is allowed to grade itself: this
//! example prints, from the Rust that already settled in regtest,
//! the leaf and vault script, one unbuffered and three buffered CETs
//! (tail-low, a grid step, tail-high) with their sighashes, the
//! oracle outcome adaptor point, five guard adaptor signatures
//! (65-byte musig2 encoding) and the attestation scalar that adapts
//! them. The Python tests pin these bytes and must verify every
//! signature, and the adapted plain signature must pass the repo's
//! BIP-340 verifier.
//!
//! Fixed test secrets only (the guarded.rs test fixture shape:
//! user 1, HP 2, guards 10..16, oracle 20, nonce 21, fund 30).
//! Signet/test design only: no mainnet, no real funds, no token.
//!
//! Run: `cargo run --offline --example guard_crypto_vector`

use bitcoin::hashes::{sha256d, Hash};
use bitcoin::{Amount, OutPoint, TxOut};
use musig2::BinaryEncoding;
use satd_vault::buffered::{cet_tx_buffered, BufferedTerms, SettlementScripts};
use satd_vault::guarded::{
    adapt_guard, cet_tx_v2, escrow_output, guarded_vault, hp_leg_escrow_output,
    outcome_message_v2, outcome_v2, sighash_v2, sign_guard_adaptor, verify_guard_adaptor,
    GuardSet,
};
use satd_vault::oracle::{adaptation_secret, announce, attest};
use satd_vault::terms::VaultTerms;
use satd_vault::tx::payout_script_pubkey;
use secp256k1::{PublicKey, Secp256k1, SecretKey};

fn secret(b: u8) -> SecretKey {
    let mut k = [0u8; 32];
    k[31] = b;
    k[0] = 0x11;
    SecretKey::from_slice(&k).unwrap()
}

fn xonly_of(sk: &SecretKey) -> [u8; 32] {
    PublicKey::from_secret_key(&Secp256k1::new(), sk).serialize()[1..]
        .try_into()
        .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let secp = Secp256k1::new();
    let user = PublicKey::from_secret_key(&secp, &secret(1)).serialize();
    let hp = PublicKey::from_secret_key(&secp, &secret(2)).serialize();
    let terms = VaultTerms::new(user, hp, 9_000_000, 1_000_000, 1_700_000_000).unwrap();
    let set = GuardSet {
        guard_xonly: std::array::from_fn(|i| xonly_of(&secret(10 + i as u8))),
        oracle_xonly: xonly_of(&secret(20)),
    };
    let vault = guarded_vault(&terms, &set).unwrap();
    let outpoint = OutPoint {
        txid: bitcoin::Txid::from_raw_hash(sha256d::Hash::from_byte_array([7u8; 32])),
        vout: 0,
    };
    let fallback = (terms.maturity + 180 * 86_400) as u32;
    let (escrow, _) = escrow_output(&terms, &set, fallback).unwrap();
    let (hp_escrow, _) = hp_leg_escrow_output(&terms, &set, fallback).unwrap();
    let fund_key = PublicKey::from_secret_key(&secp, &secret(30)).serialize();
    let scripts = SettlementScripts {
        holder_escrow: escrow.script_pubkey.clone(),
        hp_leg_escrow: hp_escrow.script_pubkey.clone(),
        hp_fee: payout_script_pubkey(&hp).unwrap(),
        fund: payout_script_pubkey(&fund_key).unwrap(),
    };
    println!("user_pubkey {}", hex(&user));
    println!("hp_pubkey {}", hex(&hp));
    for (i, k) in set.guard_xonly.iter().enumerate() {
        println!("guard_xonly_{} {}", i + 1, hex(k));
    }
    println!("leaf {}", hex(vault.leaf.as_bytes()));
    println!("vault_script {}", hex(vault.script_pubkey.as_bytes()));
    for (name, s) in [
        ("holder_escrow", &scripts.holder_escrow),
        ("hp_leg_escrow", &scripts.hp_leg_escrow),
        ("hp_fee", &scripts.hp_fee),
        ("fund", &scripts.fund),
    ] {
        println!("script_{name} {}", hex(s.as_bytes()));
    }
    println!("funding_txid {}", outpoint.txid);
    let ann = announce(&secret(20), &secret(21));

    // One unbuffered CET (grid step at outcome 151) and three
    // buffered ones, same outcome point construction for both.
    let bt = BufferedTerms::new(terms.clone(), 6_393).unwrap();
    let mut cases: Vec<(String, usize, bitcoin::Transaction, TxOut)> = Vec::new();
    {
        let prev = TxOut {
            value: Amount::from_sat(terms.total_sats()),
            script_pubkey: vault.script_pubkey.clone(),
        };
        let o = outcome_v2(&terms, 151).unwrap();
        let tx = cet_tx_v2(
            &vault,
            outpoint,
            &prev,
            &o,
            &escrow.script_pubkey,
            &payout_script_pubkey(&hp).unwrap(),
            1_000,
        )
        .unwrap();
        cases.push(("unbuffered".into(), 151, tx, prev));
    }
    for index in [0usize, 151, 602] {
        let prev = TxOut {
            value: Amount::from_sat(bt.total_sats()),
            script_pubkey: vault.script_pubkey.clone(),
        };
        let o = outcome_v2(&terms, index).unwrap();
        let tx = cet_tx_buffered(&bt, &set, outpoint, &prev, &o, &scripts, 1_000).unwrap();
        cases.push(("buffered".into(), index, tx, prev));
    }
    for (form, index, tx, prev) in &cases {
        let o = outcome_v2(&terms, *index).unwrap();
        let message = outcome_message_v2(&terms, &set, &o);
        let point = ann.adaptor_point(&message).unwrap();
        let sighash = sighash_v2(tx, prev, &vault.leaf).unwrap();
        let scalar = adaptation_secret(&attest(&secret(20), &secret(21), &message).unwrap());
        let tag = format!("{form}_{index}");
        println!("{tag}_raw {}", hex(&bitcoin::consensus::serialize(tx)));
        println!("{tag}_prevout_sats {}", prev.value.to_sat());
        println!("{tag}_sighash {}", hex(&sighash));
        println!("{tag}_adaptor_point {}", hex(&point));
        println!("{tag}_attestation_scalar {}", hex(&scalar));
        for i in 0..5u8 {
            let sig = sign_guard_adaptor(&secret(10 + i), &sighash, [30 + i; 32], &point)
                .unwrap();
            verify_guard_adaptor(&set.guard_xonly[i as usize], &sig, &sighash, &point)
                .unwrap();
            println!("{tag}_guard_sig_{} {}", i + 1, hex(&sig.to_bytes()));
            println!(
                "{tag}_adapted_sig_{} {}",
                i + 1,
                hex(&adapt_guard(&sig, &scalar).unwrap())
            );
        }
    }
}

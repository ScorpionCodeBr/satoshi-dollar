//! Regtest driver half for the buffered guarded vault (item 1):
//! real five-output CETs for `prototype/regtest/rehearse_buffered.py`,
//! which asks Bitcoin Core itself to judge them. Deterministic test
//! keys, regtest only, no real money. The fund script is a test key:
//! reserve custody is open (item 9), this wires an output, not a
//! custodian.
//!
//! Modes: `address` | `spend <cet|tail_low|wrong_outcome|refund|
//! hp_leg_to_bull2> <txid> <vout> [extra]`

use satd_vault::buffered::*;
use satd_vault::guarded::*;
use satd_vault::oracle::{adaptation_secret, announce, attest};
use satd_vault::terms::VaultTerms;
use satd_vault::tx::payout_script_pubkey;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Amount, Network, OutPoint, Transaction, TxOut};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use std::str::FromStr;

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

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let secp = Secp256k1::new();
    let t = VaultTerms::new(
        PublicKey::from_secret_key(&secp, &secret(1)).serialize(),
        PublicKey::from_secret_key(&secp, &secret(2)).serialize(),
        9_000_000,
        1_000_000,
        1_700_000_000,
    )
    .unwrap();
    let set = GuardSet {
        guard_xonly: std::array::from_fn(|i| xonly_of(&secret(10 + i as u8))),
        oracle_xonly: xonly_of(&secret(20)),
    };
    let bt = BufferedTerms::new(
        t.clone(),
        stability_buffer_sats(t.collateral_sats, 300, 7).unwrap(),
    )
    .unwrap();
    let v = guarded_vault(&t, &set).unwrap();
    if args[1] == "address" {
        println!("vault_address={}", v.address(Network::Regtest).unwrap());
        println!("total_sats={}", bt.total_sats());
        println!("buffer_sats={}", bt.buffer_sats);
        return;
    }
    let kind = args[2].as_str();
    let outpoint = OutPoint {
        txid: bitcoin::Txid::from_str(&args[3]).unwrap(),
        vout: args[4].parse().unwrap(),
    };
    let lock = (t.maturity + 180 * 86_400) as u32;
    let (holder_escrow, _) = escrow_output(&t, &set, lock).unwrap();
    let (hp_escrow, _) = hp_leg_escrow_output(&t, &set, lock).unwrap();
    let scripts = SettlementScripts {
        holder_escrow: holder_escrow.script_pubkey.clone(),
        hp_leg_escrow: hp_escrow.script_pubkey.clone(),
        hp_fee: payout_script_pubkey(&t.hp_pubkey).unwrap(),
        fund: payout_script_pubkey(&PublicKey::from_secret_key(&secp, &secret(40)).serialize())
            .unwrap(),
    };
    if kind == "hp_leg_to_bull2" {
        // args: txid vout value. Five guards pay a BULL2 holder of
        // record (key 78, never a vault party) from the HP-leg escrow.
        let value: u64 = args[5].parse().unwrap();
        let prev = TxOut {
            value: Amount::from_sat(value),
            script_pubkey: hp_escrow.script_pubkey.clone(),
        };
        let holder = PublicKey::from_secret_key(&secp, &secret(78)).serialize();
        let mut tx = Transaction {
            version: bitcoin::transaction::Version(2),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: outpoint,
                script_sig: Default::default(),
                sequence: bitcoin::Sequence(0xFFFF_FFFE),
                witness: Default::default(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value - 1_000),
                script_pubkey: payout_script_pubkey(&holder).unwrap(),
            }],
        };
        let h = sighash_v2(&tx, &prev, &hp_escrow.leaf).unwrap();
        let mut guards: [Option<[u8; 64]>; 7] = [None; 7];
        for i in 0..5 {
            guards[i] = Some(sign_plain(&secret(10 + i as u8), &h, [70 + i as u8; 32]));
        }
        assemble_escrow_witness(&mut tx, &hp_escrow, &guards).unwrap();
        println!("tx_hex={}", serialize_hex(&tx));
        println!("vsize={}", tx.vsize());
        println!("outputs={}", value - 1_000);
        return;
    }
    let prev = TxOut {
        value: Amount::from_sat(bt.total_sats()),
        script_pubkey: v.script_pubkey.clone(),
    };
    let outcome = if kind == "tail_low" {
        outcome_for_price_v2(&t, 3_600_000).unwrap()
    } else {
        outcome_for_price_v2(&t, 9_900_000).unwrap()
    };
    let mut tx = if kind == "refund" {
        refund_tx_buffered(
            &bt,
            &set,
            outpoint,
            &prev,
            3_600_000,
            &scripts,
            1_000,
            args[5].parse().unwrap(),
        )
        .unwrap()
    } else {
        cet_tx_buffered(&bt, &set, outpoint, &prev, &outcome, &scripts, 1_000).unwrap()
    };
    let sighash = sighash_v2(&tx, &prev, &v.leaf).unwrap();
    let mut guards: [Option<[u8; 64]>; 7] = [None; 7];
    if kind == "refund" {
        for i in 0..5 {
            guards[i] = Some(sign_plain(
                &secret(10 + i as u8),
                &sighash,
                [50 + i as u8; 32],
            ));
        }
    } else {
        // Setup way: guards adaptor-sign under the buffered outcome
        // message; only the attested outcome completes five of them.
        let ann = announce(&secret(20), &secret(21));
        let point = ann
            .adaptor_point(&outcome_message_buffered(&bt, &set, &outcome))
            .unwrap();
        let adaptors: Vec<_> = (0..7)
            .map(|i| sign_guard_adaptor(&secret(10 + i), &sighash, [30 + i; 32], &point).unwrap())
            .collect();
        let attested = if kind == "wrong_outcome" {
            outcome_for_price_v2(&t, 4_500_000).unwrap()
        } else {
            outcome
        };
        let s = adaptation_secret(
            &attest(
                &secret(20),
                &secret(21),
                &outcome_message_buffered(&bt, &set, &attested),
            )
            .unwrap(),
        );
        for i in [1, 2, 4, 5, 6] {
            guards[i] = adapt_guard(&adaptors[i], &s);
        }
    }
    assemble_witness(
        &mut tx,
        &v,
        sign_plain(&secret(1), &sighash, [1u8; 32]),
        sign_plain(&secret(2), &sighash, [2u8; 32]),
        &guards,
    )
    .unwrap();
    println!("tx_hex={}", serialize_hex(&tx));
    println!("vsize={}", tx.vsize());
    println!(
        "outputs={}",
        tx.output
            .iter()
            .map(|o| o.value.to_sat().to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
}

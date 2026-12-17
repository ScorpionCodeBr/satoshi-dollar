//! Regtest driver half for the guarded vault (B-01): builds real
//! transactions for `prototype/regtest/rehearse_guarded.py`, which
//! asks Bitcoin Core itself to judge them. Deterministic test keys,
//! regtest only, no real money.
//!
//! Modes:
//!   address
//!   spend <cet|tail_low|theft_pair|theft_4guards|wrong_outcome|refund>
//!         <txid> <vout> [refund_locktime]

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
    PublicKey::from_secret_key(&Secp256k1::new(), sk).serialize()[1..].try_into().unwrap()
}
fn fixture() -> (VaultTerms, GuardSet) {
    let secp = Secp256k1::new();
    let u = PublicKey::from_secret_key(&secp, &secret(1)).serialize();
    let h = PublicKey::from_secret_key(&secp, &secret(2)).serialize();
    (
        VaultTerms::new(u, h, 9_000_000, 1_000_000, 1_700_000_000).unwrap(),
        GuardSet {
            guard_xonly: std::array::from_fn(|i| xonly_of(&secret(10 + i as u8))),
            oracle_xonly: xonly_of(&secret(20)),
        },
    )
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (t, set) = fixture();
    let v = guarded_vault(&t, &set).unwrap();
    if args[1] == "address" {
        println!("vault_address={}", v.address(Network::Regtest).unwrap());
        println!("total_sats={}", t.total_sats());
        return;
    }
    let kind = args[2].as_str();
    let outpoint = OutPoint {
        txid: bitcoin::Txid::from_str(&args[3]).unwrap(),
        vout: args[4].parse().unwrap(),
    };
    let prev = TxOut { value: Amount::from_sat(t.total_sats()), script_pubkey: v.script_pubkey.clone() };
    let (escrow, _) = escrow_output(&t, &set, (t.maturity + 180 * 86_400) as u32).unwrap();
    let hp_script = payout_script_pubkey(&t.hp_pubkey).unwrap();

    // The attested outcome, except where the scenario says otherwise.
    let outcome = if kind == "tail_low" {
        outcome_for_price_v2(&t, 3_600_000).unwrap() // 0.40x gap crash
    } else {
        outcome_for_price_v2(&t, 9_900_000).unwrap()
    };
    let mut tx: Transaction = if kind == "refund" {
        let locktime: u32 = args[5].parse().unwrap();
        refund_tx_v2(&t, &v, outpoint, &prev, 3_600_000, &escrow.script_pubkey,
                     &hp_script, 1_000, locktime).unwrap()
    } else {
        cet_tx_v2(&v, outpoint, &prev, &outcome, &escrow.script_pubkey, &hp_script, 1_000).unwrap()
    };
    if kind.starts_with("theft") {
        // B-01 itself: the pair pays itself everything.
        tx.output = vec![TxOut {
            value: Amount::from_sat(t.total_sats() - 1_000),
            script_pubkey: payout_script_pubkey(&t.user_pubkey).unwrap(),
        }];
    }
    let sighash = sighash_v2(&tx, &prev, &v.leaf).unwrap();
    let user_sig = sign_plain(&secret(1), &sighash, [1u8; 32]);
    let hp_sig = sign_plain(&secret(2), &sighash, [2u8; 32]);

    if kind == "escrow_to_holder" {
        // args: txid vout value. Five guards pay a secondary holder
        // (key 77, never a vault party) against burn evidence.
        let value: u64 = args[5].parse().unwrap();
        let prev = TxOut { value: Amount::from_sat(value),
                           script_pubkey: escrow.script_pubkey.clone() };
        let holder = PublicKey::from_secret_key(&Secp256k1::new(), &secret(77)).serialize();
        let mut tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version(2),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn { previous_output: outpoint,
                script_sig: Default::default(), sequence: bitcoin::Sequence(0xFFFF_FFFE),
                witness: Default::default() }],
            output: vec![TxOut { value: Amount::from_sat(value - 1_000),
                                 script_pubkey: payout_script_pubkey(&holder).unwrap() }],
        };
        let h = sighash_v2(&tx, &prev, &escrow.leaf).unwrap();
        let mut guards: [Option<[u8; 64]>; 7] = [None; 7];
        for i in 0..5 { guards[i] = Some(sign_plain(&secret(10 + i as u8), &h, [70 + i as u8; 32])); }
        assemble_escrow_witness(&mut tx, &escrow, &guards).unwrap();
        println!("tx_hex={}", serialize_hex(&tx));
        println!("vsize={}", tx.vsize());
        println!("outputs={}", value - 1_000);
        return;
    }
    let ann = announce(&secret(20), &secret(21));
    let point = ann.adaptor_point(&outcome_message_v2(&t, &set, &outcome)).unwrap();
    let guard_adaptors: Vec<_> = (0..7)
        .map(|i| sign_guard_adaptor(&secret(10 + i), &sighash, [30 + i; 32], &point).unwrap())
        .collect();
    let attested = if kind == "wrong_outcome" {
        outcome_for_price_v2(&t, 4_500_000).unwrap()
    } else {
        outcome
    };
    let s = adaptation_secret(
        &attest(&secret(20), &secret(21), &outcome_message_v2(&t, &set, &attested)).unwrap(),
    );

    let mut guards: [Option<[u8; 64]>; 7] = [None; 7];
    match kind {
        "theft_pair" => {}
        // Even four guards live-signing the theft cannot spend it.
        "theft_4guards" => {
            for i in 0..4 {
                guards[i] = Some(sign_plain(&secret(10 + i as u8), &sighash, [50 + i as u8; 32]));
            }
        }
        // Refund guard signatures are plain, made at setup.
        "refund" => {
            for i in 0..5 {
                guards[i] = Some(sign_plain(&secret(10 + i as u8), &sighash, [50 + i as u8; 32]));
            }
        }
        _ => {
            for i in [1, 2, 4, 5, 6] {
                guards[i] = adapt_guard(&guard_adaptors[i], &s);
            }
        }
    }
    if assemble_witness(&mut tx, &v, user_sig, hp_sig, &guards).is_err() {
        // Attack scenarios: assemble by hand exactly as an attacker
        // would, so Core -- not our own gate -- delivers the verdict.
        let mut items: Vec<Vec<u8>> = vec![hp_sig.to_vec(), user_sig.to_vec()];
        for g in guards.iter().rev() {
            items.push(g.map(|x| x.to_vec()).unwrap_or_default());
        }
        items.push(v.leaf.to_bytes());
        items.push(v.control_block.serialize());
        tx.input[0].witness = bitcoin::Witness::from_slice(&items);
    }
    println!("tx_hex={}", serialize_hex(&tx));
    println!("vsize={}", tx.vsize());
    println!("outputs={}", tx.output.iter().map(|o| o.value.to_sat().to_string())
        .collect::<Vec<_>>().join(","));
}

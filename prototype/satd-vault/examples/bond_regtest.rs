//! Regtest driver half for judges with stake: builds real bond
//! transactions for `prototype/regtest/rehearse_bond.py`, which asks
//! Bitcoin Core itself to judge them. Deterministic test keys,
//! regtest only, no real money.
//!
//! Modes:
//!   address <term_end>
//!   spend <slash_extracted|slash_no_duty|slash_4others|
//!          slash_redirected|expiry> <term_end> <txid> <vout>
//!
//! The cheating judge equivocated during his duty period (two price
//! proposals for epoch 1); the rehearsal runs inside the challenge
//! window, which is exactly when the punishment must work.

use satd_vault::bond::*;
use satd_vault::guarded::{sign_plain, sighash_v2};
use satd_vault::tx::payout_script_pubkey;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Amount, Network, OutPoint, Transaction, TxOut};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use std::str::FromStr;

const AMOUNT: u64 = 10_000_000;
const DAY: u64 = 86_400;

fn secret(b: u8) -> SecretKey {
    let mut k = [0u8; 32];
    k[0] = 0x11;
    k[31] = b;
    SecretKey::from_slice(&k).unwrap()
}
fn payout(b: u8) -> bitcoin::ScriptBuf {
    let pk = PublicKey::from_secret_key(&Secp256k1::new(), &secret(b)).serialize();
    payout_script_pubkey(&pk).unwrap()
}

/// Duty 200, stake 30, other judges' stake keys 40..45, compensation
/// 90 (a script none of the seven controls in this rehearsal, per
/// the module's deployment rule), epochs 1..=2, nonces 100...
fn fixture(term_end: u32) -> (BondTerms, Vec<(DutySlot, SecretKey)>, Vec<NonceCommitment>) {
    let mut nonces = Vec::new();
    let mut n = 100u8;
    for epoch in [1u64, 2] {
        for kind in DutyKind::ALL {
            nonces.push((DutySlot { epoch, kind }, secret(n)));
            n += 1;
        }
    }
    let commitments: Vec<_> = nonces.iter().map(|(s, k)| duty_commitment(k, *s)).collect();
    let duty_xonly = xonly_of_secret(&secret(200));
    let duty_end = term_end as u64 - 14 * DAY;
    let terms = BondTerms {
        duty_xonly,
        stake_xonly: xonly_of_secret(&secret(30)),
        other_stake_xonly: std::array::from_fn(|i| xonly_of_secret(&secret(40 + i as u8))),
        term_start: duty_end - 30 * DAY,
        duty_end,
        challenge_window_seconds: 7 * DAY,
        term_end,
        registry_root: commitments_root(&duty_xonly, &commitments).unwrap(),
        slash_script: payout(90),
        slash_fee_sats: 2_000,
    };
    (terms, nonces, commitments)
}

/// The whole fraud, as the world sees it: two signed price proposals
/// for one epoch, then the duty key anyone can compute from them.
fn extracted_duty_key(
    terms: &BondTerms,
    nonces: &[(DutySlot, SecretKey)],
    commitments: &[NonceCommitment],
) -> SecretKey {
    let slot = DutySlot { epoch: 1, kind: DutyKind::PriceProposal };
    let nonce = nonces.iter().find(|(s, _)| *s == slot).unwrap().1;
    let sign = |msg: &[u8]| {
        sign_duty_unchecked(terms.registry_root, &secret(200), &nonce, slot, msg).unwrap()
    };
    let proof = EquivocationProof {
        bond_root: terms.registry_root,
        duty_xonly: terms.duty_xonly,
        commitment: *commitments.iter().find(|c| c.slot == slot).unwrap(),
        first: sign(b"BTC 90000.00"),
        second: sign(b"BTC 45000.00"),
    };
    verify_equivocation(&proof).unwrap()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args[1] == "address" {
        let (terms, _, _) = fixture(args[2].parse().unwrap());
        let (slash, _) = bond_output(&terms).unwrap();
        println!("bond_address={}", slash.address(Network::Regtest).unwrap());
        println!("amount_sats={AMOUNT}");
        return;
    }
    let kind = args[2].as_str();
    let (terms, nonces, commitments) = fixture(args[3].parse().unwrap());
    let outpoint = OutPoint {
        txid: bitcoin::Txid::from_str(&args[4]).unwrap(),
        vout: args[5].parse().unwrap(),
    };
    let (slash, _) = bond_output(&terms).unwrap();

    // Bonding, replayed deterministically: five of the six others
    // pre-signed the one slashing transaction for this outpoint.
    let sighash = slashing_sighash(&terms, outpoint, AMOUNT).unwrap();
    let mut presigs: [Option<[u8; 64]>; OTHER_JUDGES] = [None; OTHER_JUDGES];
    for i in 0..5 {
        presigs[i] = Some(presign_slashing(&secret(40 + i as u8), &sighash, [50 + i as u8; 32]));
    }
    let record = BondRecord {
        terms: terms.clone(),
        outpoint,
        amount_sats: AMOUNT,
        commitments: commitments.clone(),
        slash_presigs: presigs,
    };
    record.validate().unwrap();
    let extracted = extracted_duty_key(&terms, &nonces, &commitments);

    let tx: Transaction = match kind {
        // Punishment with nobody live: extracted D + published presigs.
        "slash_extracted" => {
            complete_slashing(&terms, outpoint, AMOUNT, &presigs, &extracted).unwrap()
        }
        // Honest exit, judged by Core before and after the CLTV.
        "expiry" => {
            complete_expiry(&terms, outpoint, AMOUNT, &payout(30), 1_000, &secret(30)).unwrap()
        }
        // Attacks, assembled by hand exactly as an attacker would, so
        // Core -- not our own gates -- delivers the verdict.
        _ => {
            let mut tx = slashing_tx(&terms, outpoint, AMOUNT).unwrap();
            let mut sigs = presigs;
            let duty_sig: Vec<u8> = match kind {
                // Five others, no duty key: an honest judge's bond.
                "slash_no_duty" => Vec::new(),
                // Extracted D but only four others.
                "slash_4others" => {
                    sigs[4] = None;
                    sign_plain(&extracted, &sighash, [0x5A; 32]).to_vec()
                }
                // The judge knows D and redirects the bond to himself;
                // the five pre-signatures cover other outputs.
                "slash_redirected" => {
                    tx.output[0].script_pubkey = payout(30);
                    let prev = TxOut {
                        value: Amount::from_sat(AMOUNT),
                        script_pubkey: slash.script_pubkey.clone(),
                    };
                    let h = sighash_v2(&tx, &prev, &slash.leaf).unwrap();
                    sign_plain(&secret(200), &h, [0x5A; 32]).to_vec()
                }
                other => panic!("unknown kind {other}"),
            };
            let mut items: Vec<Vec<u8>> =
                sigs.iter().rev().map(|s| s.map(|x| x.to_vec()).unwrap_or_default()).collect();
            items.push(duty_sig);
            items.push(slash.leaf.to_bytes());
            items.push(slash.control_block.serialize());
            tx.input[0].witness = bitcoin::Witness::from_slice(&items);
            tx
        }
    };
    println!("tx_hex={}", serialize_hex(&tx));
    println!("vsize={}", tx.vsize());
    println!(
        "outputs={}",
        tx.output.iter().map(|o| o.value.to_sat().to_string()).collect::<Vec<_>>().join(",")
    );
}

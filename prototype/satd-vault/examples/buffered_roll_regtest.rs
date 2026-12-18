//! Regtest driver half for the buffered cooperative roll (item 1,
//! the multi-input spend `rehearse_buffered.py` did not rehearse):
//! real rolls for `prototype/regtest/rehearse_buffered_roll.py`,
//! which asks Bitcoin Core itself to judge them. Deterministic test
//! keys, regtest only, no real money. The fund script is a test key:
//! reserve custody is open (item 9), this wires an output, not a
//! custodian.
//!
//! Honest bound, stated here because a driver that signs can look
//! like a service: the guards in this file plain-sign the roll the
//! builder computed. That is NOT the buffered guard policy of
//! item 5 -- no successor bundle is verified whole, no entry
//! attestation is checked, the roll price is a constant of the
//! scenario, not an attested price, and the guard set does not
//! rotate. What Core judges here is the transaction: the guarded
//! leaf, the multi-prevout sighashes, the funder's key-path top-up
//! signatures, and the exact computed amounts.
//!
//! Modes:
//!   plan <up|below_floor>
//!   roll <up|below_floor> <variant> <vault_txid> <vault_vout>
//!        [<topup_txid> <topup_vout> <topup_sats>]...
//!        variant: honest | dummy_topup | wrong_prevout |
//!                 steal_buffer | pair_only | four_guards
//!   settle_successor <txid> <vout>
//!   builder_refusals

use satd_vault::buffered::*;
use satd_vault::guarded::*;
use satd_vault::oracle::{adaptation_secret, announce, attest};
use satd_vault::terms::VaultTerms;
use satd_vault::tx::{payout_script_pubkey, tap_tweak};

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Address, Amount, Network, OutPoint, ScriptBuf, Transaction, TxOut};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use std::str::FromStr;

const FEE: u64 = 1_000;

fn secret(b: u8) -> SecretKey {
    let mut k = [0u8; 32];
    k[31] = b;
    k[0] = 0x11;
    SecretKey::from_byte_array(k).unwrap()
}
fn xonly_of(sk: &SecretKey) -> [u8; 32] {
    PublicKey::from_secret_key(&Secp256k1::new(), sk).serialize()[1..]
        .try_into()
        .unwrap()
}
fn pubkey(b: u8) -> [u8; 33] {
    PublicKey::from_secret_key(&Secp256k1::new(), &secret(b)).serialize()
}

/// The tweaked secret spending a key-path-only payout script: the
/// funder's wallet act, test keys only. The library hands out the
/// sighash (`sighash_buffered_roll_topup`), never a secret.
fn payout_secret(sk: &SecretKey) -> SecretKey {
    let pk = PublicKey::from_secret_key(&Secp256k1::new(), sk);
    let base = if pk.serialize()[0] == 0x02 { *sk } else { sk.negate() };
    let xonly: [u8; 32] = pk.serialize()[1..].try_into().unwrap();
    let tweak = secp256k1::Scalar::from_be_bytes(tap_tweak(&xonly)).unwrap();
    base.add_tweak(&tweak).unwrap()
}

struct Scenario {
    price_cents: u64,
    /// Which five guards sign: any five, two offline, and not the
    /// same five in both scenarios.
    guards: [usize; 5],
}

fn scenario(name: &str) -> Scenario {
    match name {
        // +10%: HP leg, fee and fund all clear dust, change back.
        "up" => Scenario { price_cents: 9_900_000, guards: [0, 2, 3, 5, 6] },
        // 0.4999x: owed past 2C, inside 2C + buffer. The buffer
        // covers the holder, the HP leg is zero, and the 290-sat
        // fund share is dust that stays in the change.
        "below_floor" => Scenario { price_cents: 4_499_000, guards: [1, 2, 3, 4, 6] },
        other => panic!("unknown scenario {other}"),
    }
}

fn old_vault() -> (BufferedTerms, GuardSet) {
    let t = VaultTerms::new(pubkey(1), pubkey(2), 9_000_000, 1_000_000, 1_700_000_000).unwrap();
    let set = GuardSet {
        guard_xonly: std::array::from_fn(|i| xonly_of(&secret(10 + i as u8))),
        oracle_xonly: xonly_of(&secret(20)),
    };
    let bt = BufferedTerms::new(
        t.clone(),
        stability_buffer_sats(t.collateral_sats, 300, 7).unwrap(),
    )
    .unwrap();
    (bt, set)
}

/// Fresh party keys per roll (user 3, HP 4), priced at the roll
/// price, same notional, its own pre-funded buffer.
fn successor(bt: &BufferedTerms, price_cents: u64) -> BufferedTerms {
    let t = VaultTerms::new(
        pubkey(3),
        pubkey(4),
        price_cents,
        bt.terms.mint_cents,
        bt.terms.maturity,
    )
    .unwrap();
    BufferedTerms::new(
        t.clone(),
        stability_buffer_sats(t.collateral_sats, 300, 7).unwrap(),
    )
    .unwrap()
}

fn scripts(bt: &BufferedTerms, set: &GuardSet) -> SettlementScripts {
    let lock = (bt.terms.maturity + 180 * 86_400) as u32;
    let (holder, _) = escrow_output(&bt.terms, set, lock).unwrap();
    let (hp_leg, _) = hp_leg_escrow_output(&bt.terms, set, lock).unwrap();
    SettlementScripts {
        holder_escrow: holder.script_pubkey,
        hp_leg_escrow: hp_leg.script_pubkey,
        hp_fee: payout_script_pubkey(&bt.terms.hp_pubkey).unwrap(),
        fund: payout_script_pubkey(&pubkey(40)).unwrap(),
    }
}

/// Top-up owners in input order: the HP of record (2), then the
/// successor HP (4). Change pays the successor HP.
fn topup_secret(i: usize) -> SecretKey {
    secret([2u8, 4][i])
}
fn topup_script(i: usize) -> ScriptBuf {
    payout_script_pubkey(&pubkey([2u8, 4][i])).unwrap()
}
fn change_script() -> ScriptBuf {
    payout_script_pubkey(&pubkey(4)).unwrap()
}
fn address(script: &ScriptBuf) -> String {
    Address::from_script(script, Network::Regtest).unwrap().to_string()
}

fn print_tx(tx: &Transaction) {
    println!("tx_hex={}", serialize_hex(tx));
    println!("vsize={}", tx.vsize());
    println!("inputs={}", tx.input.len());
    println!(
        "outputs={}",
        tx.output
            .iter()
            .map(|o| o.value.to_sat().to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    println!(
        "output_scripts={}",
        tx.output
            .iter()
            .map(|o| o.script_pubkey.to_hex_string())
            .collect::<Vec<_>>()
            .join(",")
    );
}

fn dummy_outpoint(n: u8) -> OutPoint {
    use bitcoin::hashes::{sha256d, Hash};
    OutPoint {
        txid: bitcoin::Txid::from_raw_hash(sha256d::Hash::from_byte_array([n; 32])),
        vout: 1,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (bt, set) = old_vault();
    let v = guarded_vault(&bt.terms, &set).unwrap();
    let s = scripts(&bt, &set);
    let prev = TxOut {
        value: Amount::from_sat(bt.total_sats()),
        script_pubkey: v.script_pubkey.clone(),
    };

    match args[1].as_str() {
        "plan" => {
            let sc = scenario(&args[2]);
            let new = successor(&bt, sc.price_cents);
            // Amounts from the builder itself, dummy outpoints and a
            // top-up large enough to leave change; the harness
            // recomputes every number independently before funding.
            let r = roll_tx_buffered(
                &bt,
                &new,
                &set,
                dummy_outpoint(7),
                &prev,
                sc.price_cents,
                &s,
                &[(
                    dummy_outpoint(8),
                    TxOut {
                        value: Amount::from_sat(90_000_000),
                        script_pubkey: topup_script(0),
                    },
                )],
                &change_script(),
                FEE,
            )
            .unwrap();
            println!("vault_address={}", v.address(Network::Regtest).unwrap());
            println!("vault_sats={}", bt.total_sats());
            println!("buffer_sats={}", bt.buffer_sats);
            println!("price_cents={}", sc.price_cents);
            println!("successor_sats={}", new.total_sats());
            println!("successor_collateral_sats={}", new.terms.collateral_sats);
            println!("successor_buffer_sats={}", new.buffer_sats);
            println!("hp_leg_sats={}", r.hp_leg_sats);
            println!("hp_fee_sats={}", r.hp_fee_sats);
            println!("fund_sats={}", r.fund_sats);
            println!("dust_to_change_sats={}", r.dust_to_change_sats);
            println!("topup_needed_sats={}", r.topup_needed_sats);
            println!("fee_sats={FEE}");
            println!("topup1_address={}", address(&topup_script(0)));
            println!("topup2_address={}", address(&topup_script(1)));
        }
        "roll" => {
            let sc = scenario(&args[2]);
            let variant = args[3].as_str();
            // A mistyped adversarial variant must refuse, never
            // quietly build the honest roll it was meant to break.
            if ![
                "honest",
                "dummy_topup",
                "wrong_prevout",
                "steal_buffer",
                "pair_only",
                "four_guards",
            ]
            .contains(&variant)
            {
                panic!("unknown variant {variant}");
            }
            let new = successor(&bt, sc.price_cents);
            let vault_op = OutPoint {
                txid: bitcoin::Txid::from_str(&args[4]).unwrap(),
                vout: args[5].parse().unwrap(),
            };
            let mut topups: Vec<(OutPoint, TxOut)> = Vec::new();
            let mut at = 6;
            while at < args.len() {
                let i = topups.len();
                topups.push((
                    OutPoint {
                        txid: bitcoin::Txid::from_str(&args[at]).unwrap(),
                        vout: args[at + 1].parse().unwrap(),
                    },
                    TxOut {
                        value: Amount::from_sat(args[at + 2].parse().unwrap()),
                        script_pubkey: topup_script(i),
                    },
                ));
                at += 3;
            }
            let r = roll_tx_buffered(
                &bt,
                &new,
                &set,
                vault_op,
                &prev,
                sc.price_cents,
                &s,
                &topups,
                &change_script(),
                FEE,
            )
            .unwrap();
            let mut tx = r.tx;
            let mut prevouts = vec![prev.clone()];
            prevouts.extend(topups.iter().map(|(_, p)| p.clone()));

            // Vault input: both parties plus the scenario's five
            // guards, over the multi-prevout sighash. The adversarial
            // variants change exactly one thing each.
            let signed_prevouts = if variant == "wrong_prevout" {
                // Guards sign a roll whose top-up was mis-stated by
                // one satoshi: the sighash commits to all prevouts,
                // so Core must refuse the real transaction.
                let mut w = prevouts.clone();
                w[1].value = Amount::from_sat(w[1].value.to_sat() + 1);
                w
            } else {
                prevouts.clone()
            };
            let h = sighash_buffered_roll(&tx, &signed_prevouts, &v.leaf).unwrap();
            let signing: &[usize] = match variant {
                "pair_only" => &[],
                "four_guards" => &sc.guards[..4],
                _ => &sc.guards,
            };
            let mut guards: [Option<[u8; 64]>; 7] = [None; 7];
            for &i in signing {
                guards[i] = Some(sign_plain(&secret(10 + i as u8), &h, [60 + i as u8; 32]));
            }
            let user_sig = sign_plain(&secret(1), &h, [1u8; 32]);
            let hp_sig = sign_plain(&secret(2), &h, [2u8; 32]);
            if assemble_witness(&mut tx, &v, user_sig, hp_sig, &guards).is_err() {
                // Fewer than five guards: the library refuses to
                // assemble, so the theft shape is built by hand for
                // Core to judge (the guarded rehearsal's pattern).
                let mut items: Vec<Vec<u8>> = vec![hp_sig.to_vec(), user_sig.to_vec()];
                for g in guards.iter().rev() {
                    items.push(g.map(|x| x.to_vec()).unwrap_or_default());
                }
                items.push(v.leaf.to_bytes());
                items.push(v.control_block.serialize());
                tx.input[0].witness = bitcoin::Witness::from_slice(&items);
            }
            // Top-ups: the funder's real key-path signatures, except
            // the dummy the crate's weight test used until now.
            for i in 0..topups.len() {
                if variant == "dummy_topup" {
                    tx.input[i + 1].witness =
                        bitcoin::Witness::from_slice(&[[7u8; 64].to_vec()]);
                    continue;
                }
                let th = sighash_buffered_roll_topup(&tx, &prevouts, i + 1).unwrap();
                let secp = Secp256k1::new();
                let keypair =
                    secp256k1::Keypair::from_secret_key(&secp, &payout_secret(&topup_secret(i)));
                let sig = secp.sign_schnorr(&th, &keypair);
                tx.input[i + 1].witness = bitcoin::Witness::from_slice(&[sig.to_byte_array()]);
            }
            if variant == "steal_buffer" {
                // After every signature: the successor's buffer moved
                // to the change. Conserving, plausible, and exactly
                // what the sighashes exist to refuse.
                tx.output[0].value =
                    Amount::from_sat(tx.output[0].value.to_sat() - new.buffer_sats);
                let last = tx.output.len() - 1;
                tx.output[last].value =
                    Amount::from_sat(tx.output[last].value.to_sat() + new.buffer_sats);
            }
            println!("change_sats={}", r.change_sats);
            println!("dust_to_change_sats={}", r.dust_to_change_sats);
            println!("successor_buffer_sats={}", new.buffer_sats);
            print_tx(&tx);
        }
        "settle_successor" => {
            // The successor of the +10% roll settles at 0.90x its
            // own entry price, adaptor-locked the setup way: this is
            // what proves the roll's output 0 really is the guarded
            // leaf for the fresh keys at exactly 2C2 + buffer2, not
            // an amount at a script nobody can spend.
            let new = successor(&bt, 9_900_000);
            let nv = guarded_vault(&new.terms, &set).unwrap();
            let ns = scripts(&new, &set);
            let outpoint = OutPoint {
                txid: bitcoin::Txid::from_str(&args[2]).unwrap(),
                vout: args[3].parse().unwrap(),
            };
            let nprev = TxOut {
                value: Amount::from_sat(new.total_sats()),
                script_pubkey: nv.script_pubkey.clone(),
            };
            let outcome = outcome_for_price_v2(&new.terms, 8_910_000).unwrap();
            let mut tx =
                cet_tx_buffered(&new, &set, outpoint, &nprev, &outcome, &ns, FEE).unwrap();
            let sighash = sighash_v2(&tx, &nprev, &nv.leaf).unwrap();
            let ann = announce(&secret(20), &secret(21));
            let point = ann
                .adaptor_point(&outcome_message_buffered(&new, &set, &outcome))
                .unwrap();
            let adaptors: Vec<_> = (0..7)
                .map(|i| sign_guard_adaptor(&secret(10 + i), &sighash, [30 + i; 32], &point).unwrap())
                .collect();
            let attested = adaptation_secret(
                &attest(
                    &secret(20),
                    &secret(21),
                    &outcome_message_buffered(&new, &set, &outcome),
                )
                .unwrap(),
            );
            let mut guards: [Option<[u8; 64]>; 7] = [None; 7];
            for i in [1, 2, 4, 5, 6] {
                guards[i] = adapt_guard(&adaptors[i], &attested);
            }
            assemble_witness(
                &mut tx,
                &nv,
                sign_plain(&secret(3), &sighash, [3u8; 32]),
                sign_plain(&secret(4), &sighash, [4u8; 32]),
                &guards,
            )
            .unwrap();
            println!("grid_price_cents={}", outcome.price_cents);
            println!("successor_sats={}", new.total_sats());
            print_tx(&tx);
        }
        "builder_refusals" => {
            // Shapes no signature should ever be asked for. Each line
            // is the builder's own refusal, or ACCEPTED if it built
            // one -- the harness fails on ACCEPTED.
            let sc = scenario("up");
            let new = successor(&bt, sc.price_cents);
            let build = |topup_sats: u64, fee: u64| {
                roll_tx_buffered(
                    &bt,
                    &new,
                    &set,
                    dummy_outpoint(7),
                    &prev,
                    sc.price_cents,
                    &s,
                    &[(
                        dummy_outpoint(8),
                        TxOut {
                            value: Amount::from_sat(topup_sats),
                            script_pubkey: topup_script(0),
                        },
                    )],
                    &change_script(),
                    fee,
                )
            };
            let needed = build(90_000_000, FEE).unwrap().topup_needed_sats;
            let report = |name: &str, r: Result<BufferedRoll, satd_vault::tx::TxError>| {
                match r {
                    Ok(_) => println!("{name}=ACCEPTED"),
                    Err(e) => println!("{name}={e:?}"),
                }
            };
            // One satoshi short of the successor, buffer and fee.
            report("underfunded", build(needed - 1, FEE));
            // Change at the dust limit: refused, never burned to fee.
            report("dust_change", build(needed + 330, FEE));
            // A fee larger than both buffers together, top-up sized
            // for the honest fee: the fee cannot eat the buffer,
            // because the top-up -- not the vault -- is what pays it.
            let fat_fee = bt.buffer_sats + new.buffer_sats + 500_000;
            report("fee_eats_buffer", build(needed, fat_fee));
            // The same fat fee with the top-up raised to cover it
            // builds, and the successor is satoshi-identical: the
            // funder bought expensive block space, nobody's buffer.
            let paid = build(needed + (fat_fee - FEE), fat_fee).unwrap();
            println!("fat_fee_sats={fat_fee}");
            println!("fat_fee_successor_sats={}", paid.tx.output[0].value.to_sat());
            println!("fat_fee_change_sats={}", paid.change_sats);
            // A holder short at 0.40x settles; it does not roll.
            let crash = successor(&bt, 3_600_000);
            report(
                "short_holder",
                roll_tx_buffered(
                    &bt,
                    &crash,
                    &set,
                    dummy_outpoint(7),
                    &prev,
                    3_600_000,
                    &s,
                    &[(
                        dummy_outpoint(8),
                        TxOut {
                            value: Amount::from_sat(90_000_000),
                            script_pubkey: topup_script(0),
                        },
                    )],
                    &change_script(),
                    FEE,
                ),
            );
        }
        other => panic!("unknown mode {other}"),
    }
}

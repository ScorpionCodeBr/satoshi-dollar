//! Regtest driver half for the guarded vault (B-01): builds real
//! transactions for `prototype/regtest/rehearse_guarded.py`, which
//! asks Bitcoin Core itself to judge them. Deterministic test keys,
//! regtest only, no real money.
//!
//! Modes:
//!   address
//!   spend <cet|tail_low|theft_pair|theft_4guards|wrong_outcome|refund>
//!         <txid> <vout> [refund_locktime]
//!   spend theft_coalition <txid> <vout> [guard_indices_csv]
//!         user + provider + the named guards (default 0,1,2,3,4)
//!         plain-signing, live, a spend that pays everything to the
//!         user. This is the one coalition the leaf itself cannot
//!         stop, and Core ACCEPTS it; it exists so the theft tribunal
//!         (prototype/regtest/btc_proof.py) can be rehearsed against
//!         a real, confirmed theft instead of a simulated one.
//!   spend refund_initial <txid> <vout> [refund_locktime]
//!         the setup refund at P0, exactly the refund the authorized
//!         set contains. The older `refund` kind is a crash-price
//!         refund update, which is live-signed and therefore NOT in
//!         the authorized set (see below).
//!   authorized <txid> <vout> [refund_locktime]
//!         every transaction id that may legitimately spend this
//!         outpoint, fixed before funding: all 603 pre-signed CET
//!         outcomes plus the initial refund. Txids do not cover
//!         witness data, so they are known at setup no matter which
//!         five guards end up in the broadcast witness. Printed in
//!         internal order (the raw double-SHA256 bytes, what a
//!         contract computes) and in reversed display order.
//!         Two honest wrinkles, both visible in the output:
//!         * 603 outcomes are only 601 distinct CETs. Tail-low pays
//!           the 0.5x grid split and tail-high the 8.0x grid split,
//!           with the same locktime and fee, so outcome 0 is byte for
//!           byte outcome 1 and outcome 602 is outcome 601. The
//!           adaptor signatures differ (different outcome messages);
//!           the transaction does not.
//!         * Live-signed spends are not enumerable here: refund
//!           updates at later attested prices, the cooperative roll,
//!           and any fee-bumped re-signing of a CET (the anchor CPFP
//!           is the intended fee path precisely because it leaves the
//!           CET txid alone). A vault registered with this set treats
//!           every one of those as an unauthorized spend. That is a
//!           real design constraint of the tribunal, not a bug in
//!           this listing: pre-authorizing the whole refund-update
//!           space would let the coalition pick the split that robs
//!           holders most, at the earliest locktime, inside the set.
//!   witness_info
//!         the exact leaf witness layout, slot by slot, for signer
//!         attribution. `assemble_witness` builds
//!         [HP, U, G7, G6, G5, G4, G3, G2, G1, leaf script, control]
//!         (guard indices here are 0-based G1..G7 = 0..6, so guard i
//!         sits at witness index 8 - i). Clean-stack rules force
//!         exactly those nine stack items; the only legal extra is a
//!         Taproot annex AFTER the control block (12 items, indices
//!         0..10 unchanged). In tapscript a non-empty CHECKSIG /
//!         CHECKSIGADD signature that does not verify aborts the
//!         script, so in a confirmed spend a non-empty guard slot
//!         means that guard's key really signed -- Core already
//!         checked. A 65th sighash-type byte is possible in
//!         principle; the pre-signed bundle only ever uses the
//!         64-byte default form, so any other form was made live.

use satd_vault::guarded::*;
use satd_vault::oracle::{adaptation_secret, announce, attest};
use satd_vault::terms::VaultTerms;
use satd_vault::tx::payout_script_pubkey;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::{sha256, Hash};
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
/// The one fee every pre-signed transaction in this fixture carries.
/// The authorized txids are only the authorized txids at this fee.
const FEE_SATS: u64 = 1_000;
/// Setup refund locktime: maturity + 7 days, i.e. the refund schedule
/// with no live updates (a tribunal-registered vault has none).
fn initial_refund_locktime(t: &VaultTerms) -> u32 {
    refund_schedule(t.maturity, 0)[0]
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
    if args[1] == "witness_info" {
        // Slot indices are 0-based positions in the witness stack of
        // the vault input, counted from the first item, exactly as
        // `assemble_witness` builds it. Guard i (0-based) is at 8-i.
        println!("vault_address={}", v.address(Network::Regtest).unwrap());
        println!("total_sats={}", t.total_sats());
        println!("script_pubkey_hex={}", hex(v.script_pubkey.as_bytes()));
        println!("leaf_script_hex={}", hex(&v.leaf.to_bytes()));
        println!("leaf_sha256={}", hex(&sha256::Hash::hash(&v.leaf.to_bytes()).to_byte_array()));
        println!("tap_leaf_hash={}", hex(v.leaf_hash().as_byte_array()));
        println!("control_block_hex={}", hex(&v.control_block.serialize()));
        println!("witness_items=11");
        println!("witness_items_with_annex=12");
        println!("hp_slot=0");
        println!("user_slot=1");
        for i in 0..7 {
            println!("guard_{i}_slot={}", 8 - i);
            println!("guard_{i}_xonly={}", hex(&set.guard_xonly[i]));
        }
        println!("leaf_script_slot=9");
        println!("control_block_slot=10");
        println!("annex_slot=11");
        println!("user_xonly={}", hex(&xonly_of(&secret(1))));
        println!("hp_xonly={}", hex(&xonly_of(&secret(2))));
        println!("oracle_xonly={}", hex(&set.oracle_xonly));
        println!("guard_threshold={GUARD_THRESHOLD}");
        println!("p0_cents={}", t.p0_cents);
        println!("maturity={}", t.maturity);
        println!("refund_initial_locktime={}", initial_refund_locktime(&t));
        println!("fee_sats={FEE_SATS}");
        return;
    }
    if args[1] == "authorized" {
        let outpoint = OutPoint {
            txid: bitcoin::Txid::from_str(&args[2]).unwrap(),
            vout: args[3].parse().unwrap(),
        };
        let locktime: u32 = args.get(4).map(|s| s.parse().unwrap())
            .unwrap_or_else(|| initial_refund_locktime(&t));
        let prev = TxOut { value: Amount::from_sat(t.total_sats()),
                           script_pubkey: v.script_pubkey.clone() };
        let (escrow, _) = escrow_output(&t, &set, (t.maturity + 180 * 86_400) as u32).unwrap();
        let hp_script = payout_script_pubkey(&t.hp_pubkey).unwrap();
        println!("refund_locktime={locktime}");
        println!("fee_sats={FEE_SATS}");
        for index in 0..OUTCOME_V2_COUNT {
            let o = outcome_v2(&t, index).unwrap();
            let tx = cet_tx_v2(&v, outpoint, &prev, &o, &escrow.script_pubkey,
                               &hp_script, FEE_SATS).unwrap();
            let txid = tx.compute_txid();
            let kind = match o.kind {
                OutcomeKind::TailLow => "tail_low",
                OutcomeKind::Grid => "grid",
                OutcomeKind::TailHigh => "tail_high",
            };
            println!("cet index={index} kind={kind} price_bps={} txid_internal={} txid_display={}",
                     o.price_bps, hex(&txid.to_byte_array()), txid);
        }
        let refund = refund_tx_v2(&t, &v, outpoint, &prev, t.p0_cents,
                                  &escrow.script_pubkey, &hp_script, FEE_SATS,
                                  locktime).unwrap();
        let txid = refund.compute_txid();
        println!("refund_initial price_cents={} locktime={locktime} txid_internal={} txid_display={}",
                 t.p0_cents, hex(&txid.to_byte_array()), txid);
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
    } else if kind == "refund_initial" {
        // Exactly the refund `authorized` lists: P0 split, setup
        // locktime unless overridden, same fee.
        let locktime: u32 = args.get(5).map(|s| s.parse().unwrap())
            .unwrap_or_else(|| initial_refund_locktime(&t));
        refund_tx_v2(&t, &v, outpoint, &prev, t.p0_cents, &escrow.script_pubkey,
                     &hp_script, FEE_SATS, locktime).unwrap()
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
        // The coalition the leaf cannot stop: both parties plus a
        // guard threshold, plain-signing live. Core accepts this;
        // only the tribunal's authorized-set proof punishes it.
        "theft_coalition" => {
            let named: Vec<usize> = args.get(5)
                .map(|s| s.split(',').map(|x| x.parse().unwrap()).collect())
                .unwrap_or_else(|| (0..5).collect());
            for i in named {
                guards[i] = Some(sign_plain(&secret(10 + i as u8), &sighash, [80 + i as u8; 32]));
            }
        }
        // Refund guard signatures are plain, made at setup.
        "refund" | "refund_initial" => {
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
    println!("txid_internal={}", hex(&tx.compute_txid().to_byte_array()));
    println!("txid_display={}", tx.compute_txid());
    println!("wtxid_internal={}", hex(&tx.compute_wtxid().to_byte_array()));
    println!("guard_signers={}", guards.iter().enumerate()
        .filter(|(_, s)| s.is_some()).map(|(i, _)| i.to_string())
        .collect::<Vec<_>>().join(","));
}

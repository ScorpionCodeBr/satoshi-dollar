//! WP5 rehearsal helper: build the signed two-input CET for a
//! canonical-mint vault ($10,000) at a chosen entry price, settling
//! at the nearest CET grid step to a chosen attested price, so a
//! local regtest node can validate and confirm the full WP5 roll
//! chain ($90,000 -> $117,000 -> $81,000) before any Signet faucet
//! coins exist.
//!
//! Every command also takes `--mint-cents <cents>` and
//! `--created-at <unix>` (each at most once, canonical spelling
//! only): the defaults are the canonical $10,000 mint at
//! 1_700_000_000 the regtest rehearsal pins, but a real Signet
//! run is smaller-notional (one faucet drip per side cannot lock
//! 11,111,111 sats) and created now — with the defaults hard-coded
//! the helper could only build a vault whose funding block lands
//! years after its 24 h proposal window, which the ledger refuses
//! as stale-P0, so WP5 could never book. `address` prints the
//! vault_id/mint/created_at the ledger `propose` must match.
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
//!                   [--oracle-xonly <hex> --oracle-nonce-xonly <hex>
//!                    --attestation <hex>]
//!       With the three oracle options (all or none, never with
//!       --wrong-outcome) the CET is built under an external
//!       oracle's announced nonce and adapted with its published
//!       attestation signature -- the WP5 Signet shape, where
//!       `attest.py announce`/`attest-outcome` own the oracle key
//!       and this binary never sees an oracle secret. The
//!       attestation must be a valid BIP-340 signature over this
//!       vault/step outcome message under the announced key and
//!       nonce, or nothing is built. Without them, the test oracle
//!       (secret 3) announces and attests internally, as the
//!       regtest rehearsal pins.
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
use satd_vault::oracle::{
    adaptation_secret, announce, attest, outcome_message, OracleAnnouncement,
};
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

/// Vault terms the operator may size/clock for the actual run.
/// Defaults are the canonical rehearsal terms ($10,000 mint,
/// created 1_700_000_000); a Signet run passes its smaller mint
/// and its real creation time, and the same pair must go to the
/// ledger `propose` or the vault ids differ.
#[derive(Clone, Copy)]
struct TermsOptions {
    mint_cents: u64,
    created_at: u64,
}

impl Default for TermsOptions {
    fn default() -> Self {
        TermsOptions {
            mint_cents: 1_000_000,
            created_at: 1_700_000_000,
        }
    }
}

fn terms_at(p0_cents: u64, opts: TermsOptions) -> Result<VaultTerms, String> {
    VaultTerms::new(
        pubkey_of(&secret(1)).serialize(),
        pubkey_of(&secret(2)).serialize(),
        p0_cents,
        opts.mint_cents,
        opts.created_at,
    )
    .map_err(|e| e.to_string())
}

/// One spelling per integer, matching the Python CLIs' canonical
/// gate: Rust `parse::<u64>()` accepts `+9000000` and `09000000`,
/// so the command a reviewer reads could name one price, fee or
/// vout and silently build for another spelling of it (both
/// reproduced). Digits only, no sign, no leading zero unless the
/// value is exactly `0`.
fn parse_canonical<T>(s: &str, what: &str) -> Result<T, String>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return Err(format!(
            "bad {what} {s:?}: canonical decimal only (no sign, no leading zeros)"
        ));
    }
    s.parse::<T>().map_err(|e| format!("bad {what} {s:?}: {e}"))
}

fn parse_cents(s: &str, what: &str) -> Result<u64, String> {
    parse_canonical(s, what)
}

/// External-oracle inputs for `cet`: the announcement the oracle
/// published before funding and the attestation signature it
/// published for the settled step. All three or none.
#[derive(Default)]
struct OracleOptions {
    oracle_xonly: Option<String>,
    nonce_xonly: Option<String>,
    attestation: Option<String>,
}

/// Split trailing `--mint-cents`/`--created-at`/`--wrong-outcome`
/// and external-oracle options from the positional arguments. Each
/// option at most once (a repeat would silently override the first
/// sizing, the same last-wins ambiguity the Python CLIs refuse),
/// an unknown `--` token refuses instead of being read as a
/// positional, and option values take the canonical spelling.
/// Returns the positionals, the terms options, the wrong-outcome
/// flag and the oracle options (only `cet` accepts the last two;
/// other commands refuse them).
fn split_options(
    args: &[String],
    allow_cet_options: bool,
) -> Result<(Vec<String>, TermsOptions, bool, OracleOptions), String> {
    let mut positional = Vec::new();
    let mut opts = TermsOptions::default();
    let mut seen_mint = false;
    let mut seen_created = false;
    let mut wrong_outcome = false;
    let mut oracle = OracleOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mint-cents" | "--created-at" => {
                let name = args[i].clone();
                let seen = if name == "--mint-cents" {
                    &mut seen_mint
                } else {
                    &mut seen_created
                };
                if *seen {
                    return Err(format!("{name} may be given only once"));
                }
                *seen = true;
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| format!("{name} needs a value"))?;
                let parsed: u64 = parse_canonical(value, &name)?;
                if name == "--mint-cents" {
                    opts.mint_cents = parsed;
                } else {
                    opts.created_at = parsed;
                }
                i += 2;
            }
            "--wrong-outcome" if allow_cet_options => {
                if wrong_outcome {
                    return Err("--wrong-outcome may be given only once".into());
                }
                wrong_outcome = true;
                i += 1;
            }
            "--oracle-xonly" | "--oracle-nonce-xonly" | "--attestation"
                if allow_cet_options =>
            {
                let name = args[i].clone();
                let slot = match name.as_str() {
                    "--oracle-xonly" => &mut oracle.oracle_xonly,
                    "--oracle-nonce-xonly" => &mut oracle.nonce_xonly,
                    _ => &mut oracle.attestation,
                };
                if slot.is_some() {
                    return Err(format!("{name} may be given only once"));
                }
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| format!("{name} needs a value"))?;
                *slot = Some(value.clone());
                i += 2;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option {other:?}"));
            }
            _ => {
                positional.push(args[i].clone());
                i += 1;
            }
        }
    }
    Ok((positional, opts, wrong_outcome, oracle))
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

/// One canonical hex spelling, as for txids: lowercase only, exact
/// length, so the announcement/attestation a reviewer reads in the
/// transcript is the one the CET is built under.
fn parse_hex<const N: usize>(s: &str, what: &str) -> Result<[u8; N], String> {
    if s.len() != 2 * N
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "bad {what}: {} lowercase hex characters only",
            2 * N
        ));
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
            .map_err(|e| format!("bad {what}: {e}"))?;
    }
    Ok(out)
}

fn cmd_address(args: &[String]) -> Result<(), String> {
    let (args, opts, _, _) = split_options(args, false)?;
    if args.len() != 3 {
        return Err("usage: address <regtest|signet> <p0_cents> <p1_cents> \
             [--mint-cents <cents>] [--created-at <unix>]"
            .into());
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
    let terms = terms_at(p0_cents, opts)?;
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
    println!("vault_id={}", hex(&terms.vault_id));
    println!("mint_cents={}", terms.mint_cents);
    println!("created_at={}", terms.created_at);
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
    // One spelling per txid too: `Txid::from_str` accepts uppercase
    // hex, so the same funding outpoint could be named two ways in
    // the transcript while building the identical CET (reproduced).
    // The ledger and the public API name txids in lowercase hex.
    if txid.len() != 64
        || !txid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "bad txid {txid:?}: 64 lowercase hex characters only"
        ));
    }
    Ok(OutPoint::new(
        Txid::from_str(txid).map_err(|e| format!("bad txid {txid:?}: {e}"))?,
        parse_canonical(vout, "vout")?,
    ))
}

fn cmd_refund(args: &[String]) -> Result<(), String> {
    let (args, opts, _, _) = split_options(args, false)?;
    if args.len() != 9 {
        return Err("usage: refund <p0_cents> <user_txid> <user_vout> \
             <hp_txid> <hp_vout> <locktime_height> <fee_per_side_sats> \
             <current_height> <now>"
            .into());
    }
    let p0_cents = parse_cents(&args[0], "p0_cents")?;
    let user_outpoint = parse_outpoint(&args[1], &args[2])?;
    let hp_outpoint = parse_outpoint(&args[3], &args[4])?;
    let locktime: u32 = parse_canonical(&args[5], "locktime_height")?;
    let fee_per_side: u64 = parse_canonical(&args[6], "fee_per_side_sats")?;
    let current_height: u32 = parse_canonical(&args[7], "current_height")?;
    let now: u64 = parse_canonical(&args[8], "now")?;

    let terms = terms_at(p0_cents, opts)?;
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
    let (args, opts, _, _) = split_options(args, false)?;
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
    let locktime: u32 = parse_canonical(&args[4], "locktime_height")?;
    let fee_sats: u64 = parse_canonical(&args[5], "fee_sats")?;
    let current_height: u32 = parse_canonical(&args[6], "current_height")?;
    let now: u64 = parse_canonical(&args[7], "now")?;

    let terms = terms_at(p0_cents, opts)?;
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
    let (args, opts, wrong_outcome, oracle) = split_options(args, true)?;
    if args.len() != 7 {
        return Err("usage: cet <p0_cents> <p1_cents> <user_txid> <user_vout> \
             <hp_txid> <hp_vout> <fee_sats>  [--wrong-outcome] \
             [--oracle-xonly <hex> --oracle-nonce-xonly <hex> \
              --attestation <hex>] \
             [--mint-cents <cents>] [--created-at <unix>]"
            .into());
    }
    let p0_cents = parse_cents(&args[0], "p0_cents")?;
    let p1_cents = parse_cents(&args[1], "p1_cents")?;
    let user_outpoint = parse_outpoint(&args[2], &args[3])?;
    let hp_outpoint = parse_outpoint(&args[4], &args[5])?;
    let fee_sats: u64 = parse_canonical(&args[6], "fee_sats")?;

    let terms = terms_at(p0_cents, opts)?;
    let side = side_funding_txout(&terms).map_err(|e| e.to_string())?;
    let payout = cet_for_price(&terms, p1_cents)
        .ok_or_else(|| format!("no CET exists for price {p1_cents} cents"))?;

    // External oracle (WP5 Signet) or the internal test oracle
    // (regtest rehearsal). The external attestation is judged
    // before any signing: it must name the announced nonce and
    // verify as a BIP-340 signature over this vault/step outcome
    // message under the announced oracle key -- an attestation
    // for another vault, step, key or nonce adapts nothing here
    // and must refuse, not build a CET whose witnesses the chain
    // would reject after the operator believes it settled.
    let external = match (
        &oracle.oracle_xonly,
        &oracle.nonce_xonly,
        &oracle.attestation,
    ) {
        (None, None, None) => None,
        (Some(key), Some(nonce), Some(att)) => {
            if wrong_outcome {
                return Err(
                    "--wrong-outcome is the test-oracle negative control; \
                     it cannot combine with an external attestation"
                        .into(),
                );
            }
            Some((
                OracleAnnouncement {
                    oracle_xonly: parse_hex(key, "--oracle-xonly")?,
                    nonce_xonly: parse_hex(nonce, "--oracle-nonce-xonly")?,
                },
                parse_hex::<64>(att, "--attestation")?,
            ))
        }
        _ => {
            return Err(
                "--oracle-xonly, --oracle-nonce-xonly and --attestation \
                 are all-or-none"
                    .into(),
            )
        }
    };
    let outcome = outcome_message(&terms, &payout);
    let (announcement, external_attestation) = match external {
        Some((announcement, attestation)) => {
            if attestation[..32] != announcement.nonce_xonly {
                return Err(
                    "attestation nonce does not match --oracle-nonce-xonly".into(),
                );
            }
            let xonly =
                secp256k1::XOnlyPublicKey::from_byte_array(announcement.oracle_xonly)
                    .map_err(|e| format!("bad --oracle-xonly: {e}"))?;
            let signature = secp256k1::schnorr::Signature::from_byte_array(attestation);
            Secp256k1::new()
                .verify_schnorr(&signature, &outcome, &xonly)
                .map_err(|_| {
                    "attestation does not verify over this vault/step \
                     outcome message under --oracle-xonly"
                        .to_string()
                })?;
            (announcement, Some(attestation))
        }
        None => (announce(&secret(3), &oracle_nonce_secret(&terms)), None),
    };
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
    let attestation = match external_attestation {
        Some(attestation) => attestation,
        None => attest(
            &secret(3),
            &oracle_nonce_secret(&terms),
            &outcome_message(&terms, &attested_payout),
        )
        .map_err(|e| e.to_string())?,
    };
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

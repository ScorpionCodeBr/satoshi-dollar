#!/usr/bin/env python3
"""Bitcoin half of the theft tribunal, rehearsed against real Core.

The guarded vault stops the colluding pair and any four guards, but
user + provider + five guards plain-signing live is a spend Bitcoin
accepts -- that coalition is the theft this tribunal exists to
punish. Here it really happens, in regtest, and every proof a
contract would need is extracted from the raw block bytes and
re-verified locally:

  * two real guarded vaults are funded; each authorized set (603 CET
    outcomes, 601 distinct transactions, plus the initial refund) is
    enumerated by the Rust code that builds the vault and committed
    to a sorted Merkle root before either vault is spent;
  * one vault settles honestly (a pre-signed CET, five adaptor
    signatures completed by the attestation) and is shown to have NO
    non-membership proof -- an honest spend cannot be dressed as a
    theft, and the closest forged pair fails the strict inequality;
  * the other is stolen by a named coalition, in a block with other
    transactions so the Merkle trees are not trivial, and buried
    under confirmations;
  * the theft bundle is checked end to end: txid proof to the header,
    wtxid proof to the coinbase witness commitment (what binds the
    witness, hence who signed, to the block), header linkage and work
    from a checkpoint, non-membership against the registered root,
    and signer attribution from the witness slots -- the five who
    signed, the two who did not;
  * tampering fails: a flipped Merkle sibling, and a witness with one
    signature byte changed, which no longer reaches the commitment.

`run_bitcoin_half()` returns the whole bundle as plain JSON-able
data and manages its own node, so the end-to-end rehearsal can import
it and hand the bundle to a local EVM without this file knowing
anything about contracts. Bundle schema (version 1):

  schema_version, network
  checkpoint          header dict (raw_hex, height, hash_internal,
                      hash_display, prev_hash_internal,
                      merkle_root_internal, timestamp, bits, bits_hex,
                      nonce, version) + no_retarget
  headers             [header dict] checkpoint+1 .. tip, in order
  tip_height, tip_hash_internal
  witness_info        leaf script + sha256 + tap leaf hash, control
                      block, every slot index, guard/party x-only
                      keys, threshold, refund locktime, fee
  theft / legit_cet   each:
    outpoint          {txid_internal, txid_display, vout}
    vault_address, total_sats
    authorized        {root, distinct_txids, cet_outcomes,
                       cet_distinct, duplicate_cet_indices,
                       refund_locktime, refund_txid_internal,
                       leaf_count, padded_size, txids_internal}
    spend             SPV bundle from btc_proof.extract_spv
                      (raw_tx_hex, tx_index, block_hash_internal,
                      tx_merkle_proof, wtxid_merkle_proof,
                      coinbase_raw_hex, coinbase_merkle_proof, ...)
                      + input_index, confirmations
    non_membership    {pred_txid_internal, pred_index, pred_proof,
                       succ_txid_internal, succ_index, succ_proof}
                      or null for the honest CET
    forged_non_membership   honest CET only: the closest lie, for
                      the contract's negative test
    attribution       signing_guards, silent_guards, slots, layout

All hashes internal order unless named *_display. Regtest only,
deterministic test keys, no real money.

Honest limits of this half, stated here so nobody has to dig:
live-signed legitimate spends (refund updates, the cooperative roll,
a fee-bumped CET re-signing) are not in the authorized set and would
read as theft; the escrow's authorized payout set depends on a holder
snapshot no trustless commitment exists for yet; a false price signed
once, silence, miner censorship and a reorg deeper than the
confirmation rule are not provable by any of this.
"""
import argparse, json, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from btc_proof import (AuthorizedSet, RegtestCore, extract_spv, parse_tx,
                       verify_bitcoin_merkle, verify_header_chain, verify_spv,
                       witness_attribution, GUARD_SLOTS)

VAULT = os.path.join(os.path.dirname(HERE), "satd-vault")
CARGO = shutil.which("cargo") or os.path.expanduser("~/.cargo/bin/cargo")

class Checks:
    def __init__(self, echo=True):
        self.results, self.echo = [], echo
    def check(self, name, ok, detail=""):
        self.results.append((name, bool(ok)))
        if self.echo: print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
        return bool(ok)
    @property
    def failed(self): return [n for n, ok in self.results if not ok]

def example_lines(*args):
    out = subprocess.run([CARGO, "run", "--quiet", "--offline", "--example",
                          "guarded_regtest", "--", *map(str, args)],
                         capture_output=True, text=True, cwd=VAULT)
    if out.returncode: raise RuntimeError(out.stderr)
    return out.stdout.strip().splitlines()

def example(*args):
    return dict(l.split("=", 1) for l in example_lines(*args) if "=" in l)

def witness_info():
    kv = example("witness_info")
    info = {k: kv[k] for k in
            ("vault_address", "script_pubkey_hex", "leaf_script_hex",
             "leaf_sha256", "tap_leaf_hash", "control_block_hex",
             "user_xonly", "hp_xonly", "oracle_xonly")}
    info.update({k: int(kv[k]) for k in
                 ("total_sats", "witness_items", "witness_items_with_annex",
                  "hp_slot", "user_slot", "leaf_script_slot",
                  "control_block_slot", "annex_slot", "guard_threshold",
                  "p0_cents", "maturity", "refund_initial_locktime", "fee_sats")})
    info["guard_slots"] = {str(i): int(kv[f"guard_{i}_slot"]) for i in range(7)}
    info["guard_xonly"] = [kv[f"guard_{i}_xonly"] for i in range(7)]
    assert info["guard_slots"] == {str(i): s for i, s in GUARD_SLOTS.items()}, \
        "Rust witness layout and btc_proof table disagree"
    return info

def authorized_for(txid_display, vout):
    """(AuthorizedSet, metadata) for one vault outpoint, enumerated by
    the Rust vault code -- never re-derived in Python, so the set the
    tribunal commits to is the set the vault actually pre-signed."""
    cets, refund, meta = [], None, {}
    for line in example_lines("authorized", txid_display, vout):
        head, _, rest = line.partition(" ")
        if head in ("cet", "refund_initial"):
            d = dict(t.split("=", 1) for t in rest.split())
            (cets.append(d) if head == "cet" else None)
            if head == "refund_initial": refund = d
        elif "=" in line:
            k, v = line.split("=", 1); meta[k] = v
    cet_ids = [bytes.fromhex(c["txid_internal"]) for c in cets]
    dupes = sorted(int(c["index"]) for c in cets
                   if cet_ids.count(bytes.fromhex(c["txid_internal"])) > 1)
    authorized = AuthorizedSet(cet_ids + [bytes.fromhex(refund["txid_internal"])])
    return authorized, {
        "root": authorized.root.hex(),
        "distinct_txids": len(authorized.txids),
        "cet_outcomes": len(cets),
        "cet_distinct": len(set(cet_ids)),
        "duplicate_cet_indices": dupes,
        "refund_locktime": int(refund["locktime"]),
        "refund_txid_internal": refund["txid_internal"],
        "refund_txid_display": refund["txid_display"],
        "leaf_count": len(authorized.leaves),
        "padded_size": authorized.padded_size,
        "txids_internal": [t.hex() for t in authorized.txids],
        "fee_sats": int(meta["fee_sats"]),
    }

def run_bitcoin_half(port=29621, theft_guards=(0, 2, 3, 5, 6),
                     confirmations=12, checks=None):
    """Fund, settle one vault honestly, steal the other, extract and
    verify every proof. Returns the JSON-able bundle described in the
    module docstring; the node is stopped before returning, because
    the bundle carries every header and proof a contract needs."""
    c = checks or Checks()
    info = witness_info()
    with RegtestCore(port=port) as core:
        rpc = core.rpc
        rpc("createwallet", "w")
        addr = rpc("getnewaddress", wallet="w")
        rpc("generatetoaddress", 101, addr)
        checkpoint = core.header_at(101)
        checkpoint["no_retarget"] = True  # regtest pins its bits
        vault, total = info["vault_address"], info["total_sats"]
        utxos = []
        for _ in range(2):
            txid = rpc("sendtoaddress", vault, f"{total/1e8:.8f}", wallet="w")
            tx = rpc("getrawtransaction", txid, "true")
            utxos.append((txid, next(o["n"] for o in tx["vout"]
                                     if o["scriptPubKey"].get("address") == vault)))
        rpc("generatetoaddress", 1, addr)
        legit_utxo, theft_utxo = utxos
        sets = {}
        for name, utxo in (("legit_cet", legit_utxo), ("theft", theft_utxo)):
            sets[name] = authorized_for(*utxo)
        a, m = sets["theft"]
        c.check("authorized set: 603 outcomes, 601 distinct CETs, "
                "tails duplicate the end grid splits",
                m["cet_outcomes"] == 603 and m["cet_distinct"] == 601
                and m["duplicate_cet_indices"] == [0, 1, 601, 602],
                f"distinct incl. refund {m['distinct_txids']}, "
                f"leaves {m['leaf_count']} padded {m['padded_size']}, "
                f"root {m['root'][:16]}...")
        refund = example("spend", "refund_initial", *theft_utxo)
        c.check("initial refund the Rust code signs is the refund in the set",
                bytes.fromhex(refund["txid_internal"]) in a
                and refund["txid_internal"] == m["refund_txid_internal"])

        def dummies(n):
            for _ in range(n):
                rpc("sendtoaddress", rpc("getnewaddress", wallet="w"),
                    "0.00100000", wallet="w")

        # Honest settlement first, in a non-trivial block.
        cet = example("spend", "cet", *legit_utxo)
        c.check("honest CET txid is in its authorized set",
                bytes.fromhex(cet["txid_internal"]) in sets["legit_cet"][0],
                f"signers {cet['guard_signers']}")
        dummies(3)
        cet_txid = rpc("sendrawtransaction", cet["tx_hex"])
        rpc("generatetoaddress", 1, addr)

        # Four guards still cannot; five can, and Core says so itself.
        four = example("spend", "theft_4guards", *theft_utxo)
        v = rpc("testmempoolaccept", json.dumps([four["tx_hex"]]))[0]
        c.check("Core rejects the theft with four guards", not v["allowed"],
                v.get("reject-reason", ""))
        theft = example("spend", "theft_coalition", *theft_utxo,
                        ",".join(map(str, theft_guards)))
        v = rpc("testmempoolaccept", json.dumps([theft["tx_hex"]]))[0]
        c.check("Core ACCEPTS user+provider+5 guards paying themselves "
                "(the real theft)", v["allowed"],
                f"guards {theft['guard_signers']} vsize {theft['vsize']} "
                f"outputs {theft['outputs']}")
        c.check("theft txid is NOT in the authorized set",
                bytes.fromhex(theft["txid_internal"]) not in a)
        dummies(5)
        theft_txid = rpc("sendrawtransaction", theft["tx_hex"])
        rpc("generatetoaddress", confirmations, addr)

        tip = rpc("getblockcount")
        headers = core.headers(checkpoint["height"] + 1, tip)
        chain = verify_header_chain(checkpoint, headers)
        c.check("every header from checkpoint to tip links and has work",
                all(chain.values()) and len(chain) == len(headers),
                f"{len(headers)} headers, tip {tip}")

        bundle = {"schema_version": 1, "network": "regtest",
                  "checkpoint": checkpoint, "headers": headers,
                  "tip_height": tip,
                  "tip_hash_internal": headers[-1]["hash_internal"],
                  "witness_info": info}
        for name, utxo, txid in (("theft", theft_utxo, theft_txid),
                                 ("legit_cet", legit_utxo, cet_txid)):
            authorized, meta = sets[name]
            spend = extract_spv(core, txid)
            spend["input_index"] = next(
                i for i, x in enumerate(spend["inputs"])
                if x["prev_txid_display"] == utxo[0] and x["vout"] == utxo[1])
            spend["confirmations"] = tip - spend["block_height"] + 1
            spv = verify_spv(spend)
            if name == "theft":
                for k, ok in spv.items(): c.check(f"theft SPV: {k}", ok)
            else:
                c.check("honest CET SPV bundle verifies whole", all(spv.values()),
                        str([k for k, ok in spv.items() if not ok]))
            attribution = witness_attribution(spend["raw_tx_hex"],
                                              spend["input_index"],
                                              info["leaf_script_hex"])
            entry = {
                "outpoint": {"txid_display": utxo[0], "vout": utxo[1],
                             "txid_internal": bytes.fromhex(utxo[0])[::-1].hex()},
                "vault_address": vault, "total_sats": total,
                "authorized": meta, "spend": spend,
                "non_membership": authorized.non_membership(
                    bytes.fromhex(spend["txid_internal"])),
                "attribution": attribution,
            }
            bundle[name] = entry

        t, l = bundle["theft"], bundle["legit_cet"]
        c.check("theft block is not trivial (real Merkle trees)",
                t["spend"]["block_tx_count"] >= 6
                and len(t["spend"]["tx_merkle_proof"]) >= 3,
                f"{t['spend']['block_tx_count']} txs, theft at index "
                f"{t['spend']['tx_index']}, proof "
                f"{len(t['spend']['tx_merkle_proof'])} siblings, "
                f"{t['spend']['confirmations']} confirmations")
        c.check("non-membership proof verifies against the registered root",
                AuthorizedSet.verify_non_membership(
                    bytes.fromhex(t["spend"]["txid_internal"]),
                    t["non_membership"], bytes.fromhex(t["authorized"]["root"])),
                f"pred index {t['non_membership']['pred_index']} of "
                f"{t['authorized']['leaf_count']} leaves")
        c.check("attribution names exactly the coalition, nobody else",
                t["attribution"]["layout_ok"]
                and t["attribution"]["signing_guards"] == sorted(theft_guards)
                and t["attribution"]["user_signed"] and t["attribution"]["hp_signed"]
                and t["attribution"]["leaf_sha256"] == info["leaf_sha256"],
                f"signed {t['attribution']['signing_guards']} "
                f"silent {t['attribution']['silent_guards']} "
                f"items {t['attribution']['witness_items']}")
        core_proof = rpc("gettxoutproof", json.dumps([theft_txid]))
        c.check("Core's own SPV proof agrees the theft is in that block",
                rpc("verifytxoutproof", core_proof) == [theft_txid])
        c.check("honest CET has no non-membership proof",
                l["non_membership"] is None,
                f"signers {l['attribution']['signing_guards']}")
        forged = sets["legit_cet"][0].forged_pair_for_member(
            bytes.fromhex(l["spend"]["txid_internal"]))
        l["forged_non_membership"] = forged
        c.check("closest forged pair for the honest CET fails verification",
                not AuthorizedSet.verify_non_membership(
                    bytes.fromhex(l["spend"]["txid_internal"]), forged,
                    bytes.fromhex(l["authorized"]["root"])))
        # Tampering: one flipped sibling, one changed signature byte.
        bad = json.loads(json.dumps(t["spend"]))
        s = bytearray(bytes.fromhex(bad["tx_merkle_proof"][0])); s[0] ^= 1
        bad["tx_merkle_proof"][0] = bytes(s).hex()
        c.check("flipped Merkle sibling breaks the SPV bundle",
                not all(verify_spv(bad).values()))
        raw = bytearray(bytes.fromhex(t["spend"]["raw_tx_hex"]))
        sig = parse_tx(bytes(raw))["witness"][0][GUARD_SLOTS[sorted(theft_guards)[0]]]
        at = bytes(raw).index(sig); raw[at] ^= 1
        c.check("one changed witness byte no longer reaches the "
                "coinbase commitment (attribution cannot be edited)",
                not verify_bitcoin_merkle(
                    parse_tx(bytes(raw))["wtxid_internal"], t["spend"]["tx_index"],
                    [bytes.fromhex(p) for p in t["spend"]["wtxid_merkle_proof"]],
                    bytes.fromhex(t["spend"]["wtxid_merkle_root_internal"])))
        return bundle

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=29621)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    checks = Checks()
    bundle = run_bitcoin_half(port=args.port, checks=checks)
    if args.out is None:
        with tempfile.NamedTemporaryFile(
            mode="w", prefix="tribunal-btc-proofs-", suffix=".json",
            delete=False, encoding="utf-8"
        ) as f:
            json.dump(bundle, f, indent=2)
            out_path = f.name
    else:
        out_path = args.out
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(bundle, f, indent=2)
    passed = sum(ok for _, ok in checks.results)
    print(f"\n{passed}/{len(checks.results)} PASS   proofs: {out_path}")
    return 1 if checks.failed else 0

if __name__ == "__main__":
    sys.exit(main())

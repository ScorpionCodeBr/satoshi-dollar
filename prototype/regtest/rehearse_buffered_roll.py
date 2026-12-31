#!/usr/bin/env python3
"""Regtest proof of the buffered cooperative roll (item 1, 2026-12-17).

The one buffered shape `rehearse_buffered.py` did not put in front of
Bitcoin Core: the multi-input roll, where the old guarded vault and
funder top-up inputs spend together into the successor vault
(2C2 + buffer2), the old HP-leg escrow, the HP fee, the fund share
and change. Until this rehearsal the only top-up witness anywhere in
the crate was a 64-byte dummy of the right size, and the multi-prevout
sighashes had never been judged by anything but their own code.

Core judges, in order: five rolls it must refuse (dummy top-up
witness, guards signing a top-up mis-stated by one satoshi, the
successor's buffer moved to the change after signing, the pair alone,
the pair plus four guards), the honest +10% roll mined and read back
output by output, that successor settling through an adaptor-locked
buffered CET under its fresh keys -- the proof output 0 is the guarded
leaf at exactly 2C2 + buffer2, not an amount at a dead script -- and a
0.4999x roll where the buffer covers a holder owed past 2C, two top-up
inputs from two owners, and the dust fund share stays in the change
instead of burning. Builder refusals (underfunded, dust change, a fee
that would eat the buffer, a short holder) are checked first, labelled
builder checks, never presented as Core verdicts.

Amounts are not trusted from Rust: this file recomputes the integer
waterfall from the terms and refuses to fund anything the plan states
differently. Scripts come from Rust, and the successor script is
proved spendable by spending it; pinning the Python taproot derivation
byte-for-byte against Rust is item 5's named residue, not done here.

Honest bound: the driver plain-signs guards over the builder's roll.
That is not the buffered guard policy (item 5): no successor bundle
verified whole, no entry attestation, the price is a scenario constant
rather than an attested price, no guard-set rotation. What is proved
is the transaction. Regtest only; deterministic test keys; no real
money. The fund script is a test key -- reserve custody stays open
(item 9).
"""
import json, os, shutil, socket, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
VAULT = os.path.join(os.path.dirname(HERE), "satd-vault")
BITCOIND = shutil.which("bitcoind") or os.path.expanduser("~/.local/bin/bitcoind")
CLI = shutil.which("bitcoin-cli") or os.path.expanduser("~/.local/bin/bitcoin-cli")
CARGO = shutil.which("cargo") or os.path.expanduser("~/.cargo/bin/cargo")
FAIL, DONE = [], []

def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    DONE.append(name)
    if not ok: FAIL.append(name)

def example(*args):
    out = subprocess.run([CARGO, "run", "--quiet", "--offline", "--example",
                          "buffered_roll_regtest", "--", *map(str, args)],
                         capture_output=True, text=True, cwd=VAULT)
    if out.returncode: raise SystemExit(out.stderr)
    return dict(l.split("=", 1) for l in out.stdout.strip().splitlines())

# --- independent amounts: the integer waterfall from the terms only.
MINT, P0, FEE, ANCHOR, DUST = 1_000_000, 9_000_000, 1_000, 240, 330

def buffer_of(collateral):
    return -(-collateral * 300 * 7 // (10_000 * 365))  # ceil, 3%/yr, 7d

def waterfall(total, buffer, price, cost):
    net = total - cost
    owed = MINT * 100_000_000 // price
    holder = min(owed, net)
    paid = min(buffer, net - holder)
    fund = paid * 2_000 // 10_000
    return holder, net - holder - paid, paid - fund, fund, owed

def expected_roll(price):
    c = MINT * 100_000_000 // P0
    buffer, total = buffer_of(c), 2 * c + buffer_of(c)
    holder, hp_leg, hp_fee, fund, owed = waterfall(total, buffer, price, 0)
    assert owed <= total, "scenario must be a roll, not a settlement"
    shares, dust = [], 0
    for share in (hp_leg, hp_fee, fund):
        if 0 < share <= DUST: dust, share = dust + share, 0
        shares.append(share)
    c2, b2 = MINT * 100_000_000 // price, buffer_of(MINT * 100_000_000 // price)
    assert holder == c2
    total2 = 2 * c2 + b2
    return dict(vault_sats=total, buffer_sats=buffer, successor_sats=total2,
                successor_collateral_sats=c2, successor_buffer_sats=b2,
                hp_leg_sats=shares[0], hp_fee_sats=shares[1],
                fund_sats=shares[2], dust_to_change_sats=dust,
                topup_needed_sats=total2 + sum(shares) + FEE - total)

def main():
    # An ephemeral port and a throwaway datadir: other rehearsals and
    # other agents keep their own nodes.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0)); port = probe.getsockname()[1]
    datadir = tempfile.mkdtemp(prefix="satd-buffered-roll-")
    proc = subprocess.Popen([BITCOIND, "-regtest", f"-datadir={datadir}",
                             "-listen=0", "-fallbackfee=0.0001", "-txindex=1",
                             f"-rpcport={port}"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def rpc(*args, wallet=None):
        cmd = [CLI, "-regtest", f"-datadir={datadir}", f"-rpcport={port}"]
        if wallet: cmd.append(f"-rpcwallet={wallet}")
        out = subprocess.run(cmd + [str(a) for a in args],
                             capture_output=True, text=True)
        if out.returncode: raise RuntimeError(out.stderr.strip())
        s = out.stdout.strip()
        try: return json.loads(s)
        except (json.JSONDecodeError, RecursionError): return s  # RecursionError: measured 2026-12-31, a reply nested 16,000 deep escaped as a crash instead of this raw-string fallback
    try:
        for _ in range(100):
            try: rpc("getblockcount"); break
            except Exception: time.sleep(0.2)
        rpc("createwallet", "w")
        addr = rpc("getnewaddress", wallet="w")
        rpc("generatetoaddress", 101, addr)

        plans, want = {}, {}
        for name, price in (("up", 9_900_000), ("below_floor", 4_499_000)):
            plans[name], want[name] = example("plan", name), expected_roll(price)
            check(f"plan {name} matches the independent waterfall",
                  all(int(plans[name][k]) == v for k, v in want[name].items())
                  and int(plans[name]["price_cents"]) == price
                  and int(plans[name]["fee_sats"]) == FEE,
                  f"successor {want[name]['successor_sats']} "
                  f"needed {want[name]['topup_needed_sats']} "
                  f"dust {want[name]['dust_to_change_sats']}")
        if FAIL:
            raise SystemExit("plan disagrees with the independent "
                             "waterfall; funding nothing")

        refused = example("builder_refusals")
        for name, needle in (("underfunded", "underfunds"),
                             ("dust_change", "dust change"),
                             ("fee_eats_buffer", "underfunds"),
                             ("short_holder", "settles")):
            check(f"builder refuses {name}",
                  refused[name] != "ACCEPTED" and needle in refused[name],
                  refused[name])
        check("a fat fee paid by the top-up leaves the successor exact",
              int(refused["fat_fee_successor_sats"]) == want["up"]["successor_sats"]
              and int(refused["fat_fee_change_sats"]) == 0,
              f"fee {refused['fat_fee_sats']} sats, buffer untouched")

        mistyped = subprocess.run(
            [CARGO, "run", "--quiet", "--offline", "--example",
             "buffered_roll_regtest", "--", "roll", "up", "steal_bufefr",
             "0" * 64, "0"], capture_output=True, text=True, cwd=VAULT)
        check("a mistyped adversarial variant refuses, never builds honest",
              mistyped.returncode != 0 and "unknown variant" in mistyped.stderr,
              "driver panic, no transaction")

        def fund(address, sats):
            txid = rpc("sendtoaddress", address, f"{sats/1e8:.8f}", wallet="w")
            tx = rpc("getrawtransaction", txid, "true")
            vout = next(o["n"] for o in tx["vout"]
                        if o["scriptPubKey"].get("address") == address)
            return txid, vout, sats

        up_change, below_change = 500_000, 700_000
        vault_up = fund(plans["up"]["vault_address"], want["up"]["vault_sats"])
        vault_below = fund(plans["below_floor"]["vault_address"],
                           want["below_floor"]["vault_sats"])
        topup_up = fund(plans["up"]["topup1_address"],
                        want["up"]["topup_needed_sats"] + up_change)
        below_total = want["below_floor"]["topup_needed_sats"] + below_change
        topups_below = [fund(plans["below_floor"]["topup1_address"], 10_000_000),
                        fund(plans["below_floor"]["topup2_address"],
                             below_total - 10_000_000)]
        rpc("generatetoaddress", 1, addr)

        def roll(name, variant, vault, topups):
            args = ["roll", name, variant, vault[0], vault[1]]
            for txid, vout, sats in topups: args += [txid, vout, sats]
            tx = example(*args)
            return tx, rpc("testmempoolaccept", json.dumps([tx["tx_hex"]]))[0]

        def mined_outputs(txid):
            tx = rpc("getrawtransaction", txid, "true")
            assert tx.get("confirmations", 0) >= 1, "not mined"
            return ([round(o["value"] * 1e8) for o in tx["vout"]],
                    [o["scriptPubKey"]["hex"] for o in tx["vout"]],
                    len(tx["vin"]))

        # Five shapes Core must refuse, one defect each, same UTXOs.
        for variant, why in (
                ("dummy_topup", "the 64-byte dummy top-up witness"),
                ("wrong_prevout", "guards signing a top-up mis-stated by 1 sat"),
                ("steal_buffer", "successor buffer moved to change after signing"),
                ("pair_only", "the pair rolling without guards"),
                ("four_guards", "the pair plus four guards")):
            _, v = roll("up", variant, vault_up, [topup_up])
            check(f"Core rejects {why}", not v["allowed"],
                  v.get("reject-reason", ""))

        tx, v = roll("up", "honest", vault_up, [topup_up])
        w = want["up"]
        outs = [w["successor_sats"], w["hp_leg_sats"], w["hp_fee_sats"],
                w["fund_sats"], up_change]
        check("Core accepts the +10% multi-input roll (any five guards)",
              v["allowed"] and int(tx["inputs"]) == 2
              and [int(x) for x in tx["outputs"].split(",")] == outs,
              f"Core vsize {v.get('vsize')} Rust vsize {tx['vsize']} outputs {tx['outputs']}")
        check("real top-up signature, the weight the dummy predicted",
              v.get("vsize") == int(tx["vsize"]) == 525
              and round(v["fees"]["base"] * 1e8) == FEE,
              f"525 vB, fee {FEE} sats in Core's own view")
        roll_txid = rpc("sendrawtransaction", tx["tx_hex"])
        rpc("generatetoaddress", 1, addr)
        got, scripts, vin = mined_outputs(roll_txid)
        check("mined roll read back from Core, satoshi and script exact",
              got == outs and vin == 2
              and scripts == tx["output_scripts"].split(",")
              and sum(got) + FEE == w["vault_sats"] + topup_up[2],
              f"{got} + {FEE} == {w['vault_sats'] + topup_up[2]}")

        # The successor spends: adaptor-locked CET at 0.90x its entry.
        cet = example("settle_successor", roll_txid, 0)
        v = rpc("testmempoolaccept", json.dumps([cet["tx_hex"]]))[0]
        holder, hp_leg, hp_fee, fund_share, _ = waterfall(
            w["successor_sats"], w["successor_buffer_sats"], 8_910_000,
            FEE + ANCHOR)
        cet_outs = [holder, hp_leg, hp_fee, fund_share, ANCHOR]
        check("Core accepts the successor's adaptor-locked CET",
              v["allowed"] and v.get("vsize") == 438
              and int(cet["grid_price_cents"]) == 8_910_000
              and [int(x) for x in cet["outputs"].split(",")] == cet_outs,
              f"Core vsize {v.get('vsize')} outputs {cet['outputs']}")
        cet_txid = rpc("sendrawtransaction", cet["tx_hex"])
        rpc("generatetoaddress", 1, addr)
        got, _, vin = mined_outputs(cet_txid)
        check("successor was the guarded leaf at exactly 2C2 + buffer2",
              got == cet_outs and vin == 1
              and sum(got) + FEE == w["successor_sats"],
              f"{got} + {FEE} == {w['successor_sats']}")

        tx, v = roll("below_floor", "honest", vault_below, topups_below)
        w = want["below_floor"]
        outs = [w["successor_sats"], w["hp_fee_sats"], below_change]
        check("Core accepts the 0.4999x roll, buffer covering the holder",
              v["allowed"] and v.get("vsize") == int(tx["vsize"]) == 497
              and int(tx["inputs"]) == 3
              and [int(x) for x in tx["outputs"].split(",")] == outs
              and int(tx["dust_to_change_sats"]) == w["dust_to_change_sats"] == 290,
              f"Core vsize {v.get('vsize')} Rust vsize {tx['vsize']} outputs {tx['outputs']}")
        below_txid = rpc("sendrawtransaction", tx["tx_hex"])
        rpc("generatetoaddress", 1, addr)
        got, scripts, vin = mined_outputs(below_txid)
        check("dust fund share in the change, not burned, in Core's view",
              got == outs and vin == 3
              and scripts == tx["output_scripts"].split(",")
              and sum(got) + FEE == w["vault_sats"] + below_total,
              f"3 inputs, no HP leg, no fund output, fee still {FEE}")

        print(f"\n{len(DONE) - len(FAIL)}/{len(DONE)} checks passed"
              f"{'' if not FAIL else '; FAILURES: ' + str(FAIL)}")
        return 1 if FAIL else 0
    finally:
        try: rpc("stop")
        except Exception: proc.terminate()
        proc.wait(timeout=30); shutil.rmtree(datadir, ignore_errors=True)

if __name__ == "__main__":
    sys.exit(main())

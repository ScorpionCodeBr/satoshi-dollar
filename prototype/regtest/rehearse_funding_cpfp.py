#!/usr/bin/env python3
"""Regtest proof: a stuck frozen funding transaction, CPFP-bumped.

``rehearse_funding_builder.py`` mined funding at an ample fee and left
the anchor "only shown created, not spent".  This is the other day:
the same builder's transaction frozen at 300 sats, signed by both
Core wallets, sitting unconfirmed in the mempool -- and the only bump
that does not orphan the pre-signed bundle, a child spending the P2A
anchor (``funding/funding_cpfp.py``), judged by Bitcoin Core at every
step.  The bundle itself is not rebuilt here; that rehearsal owns it.
What must survive the bump is exactly what the bundle commits: the
funding txid and the vault output at vout 0, byte for byte.

Also put to Core, because the design text asserts things about a
mempool: a v3 child over the v2 parent, a party double-spending its
own funding input despite final sequences (full RBF), and a griefer
spending the anyone-can-spend anchor first at the anchor's whole 240
sats, after which the honest child has to replace the pin, not merely
join.  Verdicts are printed as Core gives them.

"Stuck" in regtest is honest only as far as it goes: blocks are made
by hand here, so this proves mempool acceptance, package arithmetic
and same-block confirmation at the bumped fee -- never that a live
fee market would have left 300 sats unmined, nor relay of the package
between nodes.  All keys test keys, one process, regtest only.

    python3 prototype/regtest/rehearse_funding_cpfp.py
"""
import hashlib, json, os, shutil, socket, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
for _p in (HERE.parent / "funding", HERE.parent / "coverage",
           HERE.parent / "guard", HERE.parent / "satd-oracle",
           HERE.parent / "frost"):
    sys.path.insert(0, str(_p))

import bip340  # noqa: E402
import buffered_coverage as bc  # noqa: E402
import funding_cpfp as fc  # noqa: E402
import funding_v2 as fv  # noqa: E402
import outcome_v2 as ec  # noqa: E402
import taproot_scripts as ts  # noqa: E402

BITCOIND = shutil.which("bitcoind") or os.path.expanduser("~/.local/bin/bitcoind")
CLI = shutil.which("bitcoin-cli") or os.path.expanduser("~/.local/bin/bitcoin-cli")
N, G = bip340._N, bip340._G
PARENT_FEE, CHILD_FEE = 300, 50_000
CHECKS, FAIL = [], []

def check(name, ok, detail=""):
    CHECKS.append(name)
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)
    if not ok: FAIL.append(name)

def H(*parts):
    h = hashlib.sha256()
    for p in parts: h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.digest()

def pub(name):
    s = int.from_bytes(H("funding-cpfp regtest", name), "big") % (N - 1) + 1
    x, y = ec._jac_mul(s, G)
    return (b"\x02" if y % 2 == 0 else b"\x03") + x.to_bytes(32, "big")

USER, HP = pub("user"), pub("hp")
GUARDS = tuple(pub(f"guard-{i}")[1:] for i in range(1, 8))
P2TR = lambda s: b"\x51\x20" + H(s)

def main():
    started = time.time()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    datadir = tempfile.mkdtemp(prefix="satd-funding-cpfp-")
    proc = subprocess.Popen([BITCOIND, "-regtest", f"-datadir={datadir}",
                             "-listen=0", "-fallbackfee=0.0001", "-txindex",
                             f"-rpcport={port}"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def rpc(*args, wallet=None):
        cmd = [CLI, "-regtest", f"-datadir={datadir}", f"-rpcport={port}"]
        if wallet: cmd.append(f"-rpcwallet={wallet}")
        out = subprocess.run(cmd + [str(a) for a in args],
                             capture_output=True, text=True, timeout=120)
        if out.returncode: raise RuntimeError(out.stderr.strip())
        s = out.stdout.strip()
        try: return json.loads(s)
        except (json.JSONDecodeError, RecursionError): return s  # RecursionError: measured 2026-12-31, a reply nested 16,000 deep escaped as a crash instead of this raw-string fallback

    def judge(raw_hex):
        return rpc("testmempoolaccept", json.dumps([raw_hex]))[0]

    try:
        for _ in range(300):
            try: rpc("getblockcount"); break
            except Exception: time.sleep(0.2)
        info = rpc("getnetworkinfo")
        print(f"Core {info['subversion']} regtest, port {port}, "
              f"min relay {info['relayfee']} BTC/kvB", flush=True)
        for w in ("miner", "user", "hp", "bumper"):
            rpc("createwallet", w)
        mine = rpc("getnewaddress", wallet="miner")
        rpc("generatetoaddress", 101, mine)
        created = rpc("getblockheader", rpc("getbestblockhash"))["time"]

        terms = fv.VaultTermsV2(
            vault_id=H(USER, HP, *(v.to_bytes(8, "big")
                                   for v in (9_000_000, 1_000_000, created))),
            user_pubkey=USER, hp_pubkey=HP, p0_cents=9_000_000,
            mint_cents=1_000_000, created_at=created,
            vault_script=ts.vault_script(GUARDS, USER, HP),
            buffer_sats=6_393,
            settlement_scripts=bc.SettlementScripts(
                P2TR("a"), P2TR("b"), P2TR("c"), P2TR("d")),
            cet_fee_sats=1_000, guard_xonly=GUARDS)
        c = terms.collateral_sats

        def coin(wallet, sats):
            addr = rpc("getnewaddress", "", "bech32", wallet=wallet)
            txid = rpc("sendtoaddress", addr, f"{sats / 1e8:.8f}",
                       wallet="miner")
            return txid, addr, sats
        pending = {"user": coin("user", c + 500_000),
                   "hp": coin("hp", c + 400_000),
                   "bumper": coin("bumper", 200_000)}
        rpc("generatetoaddress", 1, mine)
        coins = {}
        for owner, (txid, addr, sats) in pending.items():
            tx = rpc("getrawtransaction", txid, "true")
            out = next(o for o in tx["vout"]
                       if o["scriptPubKey"].get("address") == addr)
            coins[owner] = (txid, out["n"], sats,
                            bytes.fromhex(out["scriptPubKey"]["hex"]), addr)
        def fresh_script(wallet):
            a = rpc("getnewaddress", "", "bech32", wallet=wallet)
            return bytes.fromhex(rpc("getaddressinfo", a,
                                     wallet=wallet)["scriptPubKey"])
        plan = fv.FundingPlan(
            terms,
            tuple(fv.FundingInput(coins[o][0], coins[o][1], coins[o][2], o,
                                  coins[o][3]) for o in ("user", "hp")),
            PARENT_FEE, fresh_script("user"), fresh_script("hp"))
        prevtxs = json.dumps([{"txid": i.txid_hex, "vout": i.vout,
                               "scriptPubKey": bytes(i.prev_script).hex(),
                               "amount": i.value_sats / 1e8}
                              for i in plan.inputs])
        signed = plan.raw.hex()
        for w in ("user", "hp"):
            signed = rpc("signrawtransactionwithwallet", signed, prevtxs,
                         wallet=w)["hex"]
        parent = rpc("decoderawtransaction", signed)
        check("frozen funding signed by both wallets, txid intact",
              parent["txid"] == plan.txid_hex
              and [v["sequence"] for v in parent["vin"]] == [0xFFFFFFFF] * 2,
              f"{parent['vsize']} vB, fee {PARENT_FEE} sats "
              f"({PARENT_FEE / parent['vsize']:.2f} sat/vB), "
              f"txid {plan.txid_hex[:16]}..")
        rpc("sendrawtransaction", signed)
        entry = rpc("getmempoolentry", plan.txid_hex)
        check("stuck: in the mempool, unconfirmed, vault not yet a UTXO",
              round(entry["fees"]["base"] * 1e8) == PARENT_FEE
              and rpc("gettxout", plan.txid_hex, 0, "false") in (None, ""),
              f"vsize {entry['vsize']}, ancestor fee "
              f"{round(entry['fees']['ancestor'] * 1e8)} sats")

        # ---- what final sequences do not prevent, in Core's words
        u = coins["user"]
        back = rpc("getnewaddress", "", "bech32", wallet="user")
        repl = rpc("createrawtransaction",
                   json.dumps([{"txid": u[0], "vout": u[1]}]),
                   json.dumps({back: round((u[2] - 100_000) / 1e8, 8)}))
        repl = rpc("signrawtransactionwithwallet", repl, wallet="user")["hex"]
        v = judge(repl)
        check("full RBF: final sequences do NOT stop a party "
              "double-spending its own funding input (abort, not steal)",
              v["allowed"], f"allowed={v['allowed']} -- the design text "
              "said 'no RBF'; Core v32.1 disagrees, and the text now says so")
        check("a replacement would carry a different txid (the orphan)",
              rpc("decoderawtransaction", repl)["txid"] != plan.txid_hex)

        # ---- the honest child, and its v3 neighbour
        bumper_coin = fc.BumperInput(coins["bumper"][0], coins["bumper"][1],
                                     200_000, coins["bumper"][3])
        change = fresh_script("bumper")
        child = fc.build_anchor_cpfp(plan, (bumper_coin,), change, CHILD_FEE)
        summary = fc.verify_anchor_cpfp(plan, child.raw, (bumper_coin,),
                                        change, CHILD_FEE)
        child_prev = json.dumps([
            {"txid": plan.txid_hex, "vout": child.anchor_vout,
             "scriptPubKey": fv.ANCHOR_SCRIPT.hex(), "amount": 240 / 1e8},
            {"txid": bumper_coin.txid_hex, "vout": bumper_coin.vout,
             "scriptPubKey": bytes(bumper_coin.prev_script).hex(),
             "amount": 200_000 / 1e8}])
        def sign_child(raw):
            return rpc("signrawtransactionwithwallet", raw.hex(), child_prev,
                       wallet="bumper")
        v3 = sign_child((3).to_bytes(4, "little") + child.raw[4:])
        v = judge(v3["hex"])
        check("Core refuses a v3 child over the v2 parent",
              not v["allowed"] and "TRUC" in v.get("reject-reason", ""),
              v.get("reject-reason", ""))

        # ---- the griefer gets to the anyone-can-spend anchor first
        pin = fc.build_anchor_cpfp(plan, (), change, 240)
        # The griefer does not use our builder politely: final sequence,
        # so BIP-125 alone would leave the pin in place.
        raw = bytearray(pin.raw); raw[42:46] = b"\xff\xff\xff\xff"
        pin_txid = hashlib.sha256(hashlib.sha256(bytes(raw)).digest()) \
            .digest()[::-1].hex()
        v = judge(bytes(raw).hex())
        check("griefer pin accepted: anyone-can-spend means anyone",
              v["allowed"], f"{v.get('vsize')} vB, fee 240 sats, "
              "final sequence")
        rpc("sendrawtransaction", bytes(raw).hex())
        check("pin in the mempool: the anchor is spent by a stranger",
              pin_txid in rpc("getrawmempool"), f"pin {pin_txid[:16]}..")

        honest = sign_child(child.raw)
        decoded = rpc("decoderawtransaction", honest["hex"])
        check("child signed by the bumper alone; anchor witness empty",
              decoded["txid"] == child.txid_hex
              and not decoded["vin"][0].get("txinwitness")
              and len(decoded["vin"][1].get("txinwitness", [])) == 2
              and summary["anchor_outpoint"] == (plan.txid_hex, 3),
              f"child {decoded['vsize']} vB (estimate "
              f"{child.vsize_estimate}), fee {CHILD_FEE} sats")
        v = judge(honest["hex"])
        check("honest child replaces the final-sequence pin (full RBF "
              "cuts both ways; it pays far above the pin)",
              v["allowed"], v.get("reject-reason", "allowed"))
        rpc("sendrawtransaction", honest["hex"])
        entry = rpc("getmempoolentry", child.txid_hex)
        package_fee = round(entry["fees"]["ancestor"] * 1e8)
        check("package priced whole by Core: parent + child fees",
              package_fee == PARENT_FEE + CHILD_FEE
              and entry["ancestorcount"] == 2,
              f"{package_fee} sats over "
              f"{entry['ancestorsize']} vB = "
              f"{package_fee / entry['ancestorsize']:.1f} sat/vB, "
              f"parent alone {PARENT_FEE / parent['vsize']:.2f}")

        rpc("generatetoaddress", 1, mine)
        p = rpc("getrawtransaction", plan.txid_hex, "true")
        k = rpc("getrawtransaction", child.txid_hex, "true")
        check("parent and child confirm in the same block, txid unmoved",
              p["blockhash"] == k["blockhash"]
              and p["txid"] == plan.txid_hex and p.get("confirmations") == 1,
              f"block {p['blockhash'][:16]}..")
        outs = [round(o["value"] * 1e8) for o in p["vout"]]
        vault = rpc("gettxout", plan.txid_hex, 0)
        check("vault output exact and live; anchor spent; changes exact",
              outs == [x for x, _ in plan.outputs]
              and round(vault["value"] * 1e8) == 22_228_615
              and vault["scriptPubKey"]["hex"] == bytes(terms.vault_script).hex()
              and rpc("gettxout", plan.txid_hex, 3) in (None, ""),
              f"{outs}")
        check("bumper change exact: the bump cost the bumper, nobody else",
              [round(o["value"] * 1e8) for o in k["vout"]] == [150_240]
              and pin_txid not in rpc("getrawmempool"))
        need = fc.required_child_fee_sats(
            parent_fee_sats=PARENT_FEE, parent_vsize=parent["vsize"],
            child_vsize=decoded["vsize"], target_milli_sat_per_vb=50_000)
        print(f"measured: 50 sat/vB package would have needed a "
              f"{need}-sat child; this one paid {CHILD_FEE}", flush=True)

        print(f"\n{len(CHECKS) - len(FAIL)}/{len(CHECKS)} checks, "
              f"height {rpc('getblockcount')}, "
              f"{time.time() - started:.1f} s wall")
        print("ALL PASS" if not FAIL else f"FAILURES: {FAIL}")
        return 1 if FAIL else 0
    finally:
        try: rpc("stop")
        except Exception: proc.terminate()
        proc.wait(timeout=60); shutil.rmtree(datadir, ignore_errors=True)

if __name__ == "__main__":
    sys.exit(main())

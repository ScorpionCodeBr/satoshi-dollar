#!/usr/bin/env python3
"""Regtest proof of the guarded vault (audit 2026-12-17, B-01/F-01).

Bitcoin Core itself judges every transaction: the colluding pair's
theft (alone, and with four guards), a CET completed with the wrong
outcome, the honest 5-of-7 CET, the 0.40x tail-low CET that had no
exit at all in v1, and a timelocked crash refund before/after its
locktime. Regtest only; deterministic test keys; no real money.
"""
import json, os, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
VAULT = os.path.join(os.path.dirname(HERE), "satd-vault")
BITCOIND = shutil.which("bitcoind") or os.path.expanduser("~/.local/bin/bitcoind")
CLI = shutil.which("bitcoin-cli") or os.path.expanduser("~/.local/bin/bitcoin-cli")
CARGO = shutil.which("cargo") or os.path.expanduser("~/.cargo/bin/cargo")
FAIL = []

def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    if not ok: FAIL.append(name)

def example(*args):
    out = subprocess.run([CARGO, "run", "--quiet", "--offline", "--example",
                          "guarded_regtest", "--", *map(str, args)],
                         capture_output=True, text=True, cwd=VAULT)
    if out.returncode: raise SystemExit(out.stderr)
    return dict(l.split("=", 1) for l in out.stdout.strip().splitlines())

def main():
    datadir = tempfile.mkdtemp(prefix="satd-guarded-")
    proc = subprocess.Popen([BITCOIND, "-regtest", f"-datadir={datadir}",
                             "-listen=0", "-fallbackfee=0.0001", "-rpcport=28543"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def rpc(*args, wallet=None):
        cmd = [CLI, "-regtest", f"-datadir={datadir}", "-rpcport=28543"]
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
        info = example("address")
        vault, total = info["vault_address"], int(info["total_sats"])
        utxos = []
        for _ in range(3):  # one joint 2C UTXO per vault, as in v2
            txid = rpc("sendtoaddress", vault, f"{total/1e8:.8f}", wallet="w")
            tx = rpc("getrawtransaction", txid, "true")
            vout = next(o["n"] for o in tx["vout"]
                        if o["scriptPubKey"].get("address") == vault)
            utxos.append((txid, vout))
        rpc("generatetoaddress", 1, addr)

        def judge(kind, utxo, *extra):
            tx = example("spend", kind, utxo[0], utxo[1], *extra)
            verdict = rpc("testmempoolaccept", json.dumps([tx["tx_hex"]]))[0]
            return tx, verdict

        # B-01: the two people who owe the money, both keys, any spend.
        for kind in ("theft_pair", "theft_4guards", "wrong_outcome"):
            tx, v = judge(kind, utxos[0])
            check(f"Core rejects {kind}", not v["allowed"],
                  v.get("reject-reason", ""))
        tx, v = judge("cet", utxos[0])
        check("Core accepts honest 5-of-7 CET (any five, nobody live)",
              v["allowed"], f"vsize {tx['vsize']} outputs {tx['outputs']}")
        cet_txid = rpc("sendrawtransaction", tx["tx_hex"])
        rpc("generatetoaddress", 1, addr)
        escrow_value = int(tx["outputs"].split(",")[0])
        pay = example("spend", "escrow_to_holder", cet_txid, 0, escrow_value)
        v = rpc("testmempoolaccept", json.dumps([pay["tx_hex"]]))[0]
        check("Core accepts escrow paying a secondary holder (A-02 path)",
              v["allowed"], f"vsize {pay['vsize']} holder sats {pay['outputs']}")
        rpc("sendrawtransaction", pay["tx_hex"]); rpc("generatetoaddress", 1, addr)

        tx, v = judge("tail_low", utxos[1])
        check("Core accepts 0.40x tail-low CET (v1 had no exit)",
              v["allowed"], f"vsize {tx['vsize']} outputs {tx['outputs']}")
        rpc("sendrawtransaction", tx["tx_hex"]); rpc("generatetoaddress", 1, addr)

        mtp = rpc("getblockheader", rpc("getbestblockhash"))["mediantime"]
        locktime = mtp + 7200
        tx, v = judge("refund", utxos[2], locktime)
        check("Core rejects crash refund before its locktime",
              not v["allowed"], v.get("reject-reason", ""))
        rpc("setmocktime", locktime + 7200)
        rpc("generatetoaddress", 12, addr)  # move median time past it
        v = rpc("testmempoolaccept", json.dumps([tx["tx_hex"]]))[0]
        check("Core accepts the same refund after its locktime",
              v["allowed"], f"outputs {tx['outputs']} (escrow+anchor, HP zero)")
        rpc("sendrawtransaction", tx["tx_hex"]); rpc("generatetoaddress", 1, addr)
        print(f"\n{'ALL PASS' if not FAIL else 'FAILURES: ' + str(FAIL)}")
        return 1 if FAIL else 0
    finally:
        try: rpc("stop")
        except Exception: proc.terminate()
        proc.wait(timeout=30); shutil.rmtree(datadir, ignore_errors=True)

if __name__ == "__main__":
    sys.exit(main())

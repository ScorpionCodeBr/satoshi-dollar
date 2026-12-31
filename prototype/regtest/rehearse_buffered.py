#!/usr/bin/env python3
"""Regtest proof of the buffered guarded vault (item 1, 2026-12-17).

Bitcoin Core itself judges every transaction: a five-output CET
(holder escrow, HP-leg escrow, HP fee, fund share, anchor) spending
one joint 2C + buffer UTXO, the HP-leg escrow paying a BULL2 holder
of record who was never a party, a CET completed with the wrong
outcome, the 0.40x tail-low CET where the holder takes collateral
and buffer, and a timelocked crash refund before/after its locktime.
Regtest only; deterministic test keys; no real money. The fund
script is a test key -- reserve custody stays open (item 9).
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
                          "buffered_regtest", "--", *map(str, args)],
                         capture_output=True, text=True, cwd=VAULT)
    if out.returncode: raise SystemExit(out.stderr)
    return dict(l.split("=", 1) for l in out.stdout.strip().splitlines())

def main():
    datadir = tempfile.mkdtemp(prefix="satd-buffered-")
    proc = subprocess.Popen([BITCOIND, "-regtest", f"-datadir={datadir}",
                             "-listen=0", "-fallbackfee=0.0001", "-rpcport=28617"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def rpc(*args, wallet=None):
        cmd = [CLI, "-regtest", f"-datadir={datadir}", "-rpcport=28617"]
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
        for _ in range(3):  # one joint 2C + buffer UTXO per vault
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

        tx, v = judge("wrong_outcome", utxos[0])
        check("Core rejects CET completed with the wrong outcome",
              not v["allowed"], v.get("reject-reason", ""))
        tx, v = judge("cet", utxos[0])
        outs = [int(x) for x in tx["outputs"].split(",")]
        check("Core accepts five-output buffered CET (any five guards)",
              v["allowed"] and len(outs) == 5,
              f"vsize {tx['vsize']} outputs {tx['outputs']}")
        check("CET conserves against 2C + buffer in Core's own view",
              sum(outs) + 1000 == total, f"{sum(outs)} + 1000 == {total}")
        cet_txid = rpc("sendrawtransaction", tx["tx_hex"])
        rpc("generatetoaddress", 1, addr)
        # Output 1 is the HP-leg escrow: BULL2 holders, not the HP.
        pay = example("spend", "hp_leg_to_bull2", cet_txid, 1, outs[1])
        v = rpc("testmempoolaccept", json.dumps([pay["tx_hex"]]))[0]
        check("Core accepts HP-leg escrow paying a BULL2 holder",
              v["allowed"], f"vsize {pay['vsize']} holder sats {pay['outputs']}")
        rpc("sendrawtransaction", pay["tx_hex"]); rpc("generatetoaddress", 1, addr)

        tx, v = judge("tail_low", utxos[1])
        outs = [int(x) for x in tx["outputs"].split(",")]
        check("Core accepts 0.40x tail-low: holder takes buffer too",
              v["allowed"] and outs == [total - 1240, 240],
              f"vsize {tx['vsize']} outputs {tx['outputs']}")
        rpc("sendrawtransaction", tx["tx_hex"]); rpc("generatetoaddress", 1, addr)

        mtp = rpc("getblockheader", rpc("getbestblockhash"))["mediantime"]
        locktime = mtp + 7200
        tx, v = judge("refund", utxos[2], locktime)
        check("Core rejects crash refund before its locktime",
              not v["allowed"], v.get("reject-reason", ""))
        rpc("setmocktime", locktime + 7200)
        rpc("generatetoaddress", 12, addr)
        v = rpc("testmempoolaccept", json.dumps([tx["tx_hex"]]))[0]
        check("Core accepts the same refund after its locktime",
              v["allowed"], f"outputs {tx['outputs']} (holder escrow+anchor)")
        rpc("sendrawtransaction", tx["tx_hex"]); rpc("generatetoaddress", 1, addr)
        print(f"\n{'ALL PASS' if not FAIL else 'FAILURES: ' + str(FAIL)}")
        return 1 if FAIL else 0
    finally:
        try: rpc("stop")
        except Exception: proc.terminate()
        proc.wait(timeout=30); shutil.rmtree(datadir, ignore_errors=True)

if __name__ == "__main__":
    sys.exit(main())

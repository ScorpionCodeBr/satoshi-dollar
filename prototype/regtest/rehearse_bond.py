#!/usr/bin/env python3
"""Regtest proof of judges with stake (2026-12-17).

Bitcoin Core itself judges every transaction. A judge who signed
two price proposals for one epoch has published his duty key to
anyone who can do the arithmetic; the rehearsal completes the
pre-signed slashing transaction with that extracted key and nobody
live, and asks Core to reject the same spend without the duty key,
with only four other judges, and redirected to the judge himself.
A second bond checks the honest exit: refused before its CLTV,
accepted after. Regtest only; deterministic test keys; no real
money.

What this does NOT prove, because the construction does not do it:
direct escrow theft by five of seven is detectable on-chain but not
automatically slashable on Bitcoin (script cannot see the theft).
See the honest limits in prototype/satd-vault/src/bond.rs.
"""
import json, os, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
VAULT = os.path.join(os.path.dirname(HERE), "satd-vault")
BITCOIND = shutil.which("bitcoind") or os.path.expanduser("~/.local/bin/bitcoind")
CLI = shutil.which("bitcoin-cli") or os.path.expanduser("~/.local/bin/bitcoin-cli")
CARGO = shutil.which("cargo") or os.path.expanduser("~/.cargo/bin/cargo")
PORT = 29547
RESULTS = []

def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    RESULTS.append((name, ok))

def example(*args):
    out = subprocess.run([CARGO, "run", "--quiet", "--offline", "--example",
                          "bond_regtest", "--", *map(str, args)],
                         capture_output=True, text=True, cwd=VAULT)
    if out.returncode: raise SystemExit(out.stderr)
    return dict(l.split("=", 1) for l in out.stdout.strip().splitlines())

def main():
    datadir = tempfile.mkdtemp(prefix="satd-bond-")
    proc = subprocess.Popen([BITCOIND, "-regtest", f"-datadir={datadir}",
                             "-listen=0", "-fallbackfee=0.0001",
                             f"-rpcport={PORT}"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def rpc(*args, wallet=None):
        cmd = [CLI, "-regtest", f"-datadir={datadir}", f"-rpcport={PORT}"]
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
        # Duties ended two weeks before term_end; the rehearsal sits
        # inside the challenge window, two hours before expiry.
        mtp = rpc("getblockheader", rpc("getbestblockhash"))["mediantime"]
        term_end = mtp + 7200
        info = example("address", term_end)
        bond, amount = info["bond_address"], int(info["amount_sats"])
        utxos = []
        for _ in range(2):  # one bond to slash, one to withdraw
            txid = rpc("sendtoaddress", bond, f"{amount/1e8:.8f}", wallet="w")
            tx = rpc("getrawtransaction", txid, "true")
            vout = next(o["n"] for o in tx["vout"]
                        if o["scriptPubKey"].get("address") == bond)
            utxos.append((txid, vout))
        rpc("generatetoaddress", 1, addr)

        def judge(kind, utxo):
            tx = example("spend", kind, term_end, utxo[0], utxo[1])
            verdict = rpc("testmempoolaccept", json.dumps([tx["tx_hex"]]))[0]
            return tx, verdict

        # Five others pre-signed, but an honest judge's duty key is
        # nobody's to use; four others are not a threshold; and the
        # judge himself, who knows the duty key, cannot redirect
        # what five signatures already committed.
        for kind in ("slash_no_duty", "slash_4others", "slash_redirected"):
            tx, v = judge(kind, utxos[0])
            check(f"Core rejects {kind}", not v["allowed"],
                  v.get("reject-reason", ""))
        # The judge cannot walk away early either.
        early, v = judge("expiry", utxos[1])
        check("Core rejects bond withdrawal before its CLTV",
              not v["allowed"], v.get("reject-reason", ""))

        tx, v = judge("slash_extracted", utxos[0])
        check("Core accepts slashing completed with the EXTRACTED "
              "duty key (nobody live)", v["allowed"],
              f"vsize {tx['vsize']} outputs {tx['outputs']} "
              "(compensation+anchor)")
        rpc("sendrawtransaction", tx["tx_hex"])
        rpc("generatetoaddress", 1, addr)

        rpc("setmocktime", term_end + 7200)
        rpc("generatetoaddress", 12, addr)  # move median time past it
        v = rpc("testmempoolaccept", json.dumps([early["tx_hex"]]))[0]
        check("Core accepts the honest withdrawal after its CLTV",
              v["allowed"], f"vsize {early['vsize']} outputs {early['outputs']}")
        rpc("sendrawtransaction", early["tx_hex"])
        rpc("generatetoaddress", 1, addr)

        passed = sum(ok for _, ok in RESULTS)
        print(f"\n{passed}/{len(RESULTS)} PASS")
        return 0 if passed == len(RESULTS) else 1
    finally:
        try: rpc("stop")
        except Exception: proc.terminate()
        proc.wait(timeout=30); shutil.rmtree(datadir, ignore_errors=True)

if __name__ == "__main__":
    sys.exit(main())

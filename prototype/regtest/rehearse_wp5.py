#!/usr/bin/env python3
"""WP5 rehearsal on a local regtest node (PHASE1_PLAN.md WP5).

Signet acceptance is blocked on faucet coins, so this rehearses the
exact WP5 on-chain leg where coins are free: a throwaway regtest
bitcoind in a temp datadir, two funding transactions (user and HP
each lock C = 11,111,111 sats to the vault P2TR address, spec
section 3), then the two-input CET for the +10% section 8 row,
adaptor-signed and adapted with the oracle test secret, broadcast,
mined, and checked output by output.

A negative control runs first: the same CET adapted with a wrong
oracle secret must be rejected by testmempoolaccept.

This proves the transaction shapes and witnesses validate and
confirm under real consensus rules. It does NOT prove anything
about Signet: different chain, test keys 1/2/3, no faucet, no
public broadcast. WP5 itself still needs Signet coins.

Usage: python3 prototype/regtest/rehearse_wp5.py [--keep-datadir]
Exit code 0 only if every check passes.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROTOTYPE = os.path.dirname(HERE)

# Canonical section 8 +10% row (whitepaper section 8): $10,000 at
# $90,000, settling at $99,000.
EXPECTED_COLLATERAL_SATS = 11_111_111
EXPECTED_USER_SATS = 10_101_010
EXPECTED_HP_SATS = 12_121_212
FEE_SATS = 212  # 212 vB signed CET at 1 sat/vB; comes out of HP share


def find_tool(name, extra_dirs):
    path = shutil.which(name)
    if path:
        return path
    for d in extra_dirs:
        candidate = os.path.join(os.path.expanduser(d), name)
        if os.path.exists(candidate):
            return candidate
    raise SystemExit(f"error: {name} not found (run scripts/check_signet_env.py)")


BITCOIND = find_tool("bitcoind", ["~/.local/bin", "~/workspace/.toolchain/bin"])
BITCOIN_CLI = find_tool("bitcoin-cli", ["~/.local/bin", "~/workspace/.toolchain/bin"])
CARGO = find_tool("cargo", ["~/.cargo/bin", "~/workspace/.toolchain/bin"])


def run(cmd, **kw):
    proc = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if proc.returncode != 0:
        raise SystemExit(
            f"error: {' '.join(cmd)} failed ({proc.returncode})\n"
            f"{proc.stdout}\n{proc.stderr}"
        )
    return proc.stdout.strip()


def cargo_example(*args):
    out = run(
        [CARGO, "run", "--quiet", "--example", "regtest_cet", "--", *args],
        cwd=PROTOTYPE,
    )
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


class Node:
    def __init__(self, datadir):
        self.datadir = datadir

    def cli(self, *args, wallet=None):
        cmd = [BITCOIN_CLI, f"-datadir={self.datadir}", "-regtest"]
        if wallet:
            cmd.append(f"-rpcwallet={wallet}")
        cmd.extend(
            "true" if a is True else "false" if a is False else str(a) for a in args
        )
        return run(cmd)

    def rpc(self, *args, wallet=None):
        return json.loads(self.cli(*args, wallet=wallet))


def main():
    keep = "--keep-datadir" in sys.argv
    datadir = tempfile.mkdtemp(prefix="satd-regtest-")
    node = Node(datadir)
    checks = []

    def check(name, ok, detail=""):
        checks.append((name, ok))
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))
        if not ok:
            raise SystemExit(f"rehearsal failed at: {name} {detail}")

    try:
        info = cargo_example("address", "regtest")
        vault_address = info["vault_address"]
        check(
            "vault terms match section 8",
            int(info["collateral_sats"]) == EXPECTED_COLLATERAL_SATS
            and int(info["cet_user_sats"]) == EXPECTED_USER_SATS
            and int(info["cet_hp_sats"]) == EXPECTED_HP_SATS,
            f"address {vault_address}",
        )

        run(
            [
                BITCOIND,
                f"-datadir={datadir}",
                "-regtest",
                "-daemon",
                "-fallbackfee=0.00001",
                "-txindex=1",
            ]
        )
        for _ in range(100):
            try:
                node.cli("getblockchaininfo")
                break
            except SystemExit:
                time.sleep(0.2)
        else:
            raise SystemExit("regtest bitcoind did not come up")

        for wallet in ("miner", "user", "hp"):
            node.cli("createwallet", wallet)
        miner_addr = node.cli("getnewaddress", wallet="miner")
        node.cli("generatetoaddress", 101, miner_addr, wallet="miner")

        # Fund each party, then each locks exactly C to the vault in
        # its own transaction (spec section 3 two-transaction shape).
        funding = {}
        for party in ("user", "hp"):
            party_addr = node.cli("getnewaddress", wallet=party)
            node.cli("sendtoaddress", party_addr, "0.2", wallet="miner")
        node.cli("generatetoaddress", 1, miner_addr, wallet="miner")
        for party in ("user", "hp"):
            txid = node.cli(
                "sendtoaddress",
                vault_address,
                f"{EXPECTED_COLLATERAL_SATS / 1e8:.8f}",
                wallet=party,
            )
            tx = node.rpc("getrawtransaction", txid, True)
            vout = next(
                o["n"]
                for o in tx["vout"]
                if o["scriptPubKey"].get("address") == vault_address
            )
            sats = round(tx["vout"][vout]["value"] * 1e8)
            check(f"{party} funding locks exactly C", sats == EXPECTED_COLLATERAL_SATS,
                  f"{txid}:{vout} {sats} sats")
            funding[party] = (txid, vout)
        node.cli("generatetoaddress", 1, miner_addr, wallet="miner")
        for party, (txid, _vout) in funding.items():
            confs = node.rpc("getrawtransaction", txid, True)["confirmations"]
            check(f"{party} funding confirmed", confs >= 1, f"{confs} conf")

        cet_args = [
            funding["user"][0], funding["user"][1],
            funding["hp"][0], funding["hp"][1],
            FEE_SATS,
        ]

        # Negative control: wrong oracle secret -> invalid witnesses.
        bad = cargo_example("cet", *[str(a) for a in cet_args], "--wrong-oracle")
        verdict = node.rpc("testmempoolaccept", json.dumps([bad["cet_hex"]]))[0]
        check(
            "wrong-oracle CET rejected by consensus validation",
            verdict["allowed"] is False,
            verdict.get("reject-reason", ""),
        )

        good = cargo_example("cet", *[str(a) for a in cet_args])
        check(
            "CET outputs match section 8 (+10%, fee from HP share)",
            int(good["cet_user_sats"]) == EXPECTED_USER_SATS
            and int(good["cet_hp_sats"]) == EXPECTED_HP_SATS - FEE_SATS,
            f"user {good['cet_user_sats']} hp {good['cet_hp_sats']} "
            f"vsize {good['cet_vsize']}",
        )
        verdict = node.rpc("testmempoolaccept", json.dumps([good["cet_hex"]]))[0]
        check("adapted CET accepted by testmempoolaccept", verdict["allowed"] is True)

        cet_txid = node.cli("sendrawtransaction", good["cet_hex"])
        check("CET txid matches builder", cet_txid == good["cet_txid"], cet_txid)
        node.cli("generatetoaddress", 1, miner_addr, wallet="miner")
        cet = node.rpc("getrawtransaction", cet_txid, True)
        check("CET confirmed", cet["confirmations"] >= 1,
              f"{cet['confirmations']} conf, block {cet['blockhash'][:16]}...")
        paid = sorted(round(o["value"] * 1e8) for o in cet["vout"])
        check(
            "on-chain split is exact",
            paid == sorted([EXPECTED_USER_SATS, EXPECTED_HP_SATS - FEE_SATS]),
            f"outputs {paid} sats",
        )
        spent = {(i["txid"], i["vout"]) for i in cet["vin"]}
        check(
            "CET spends both funding UTXOs",
            spent == {funding["user"], funding["hp"]},
            str(sorted(spent)),
        )
        height = node.rpc("getblockchaininfo")["blocks"]
        print(f"\nRegtest rehearsal complete at height {height}: "
              f"{sum(ok for _, ok in checks)}/{len(checks)} checks passed.")
        print("This is a regtest rehearsal only — WP5 on Signet still "
              "needs faucet coins.")
    finally:
        try:
            node.cli("stop")
        except SystemExit:
            pass
        if keep:
            print(f"datadir kept at {datadir}")
        else:
            shutil.rmtree(datadir, ignore_errors=True)


if __name__ == "__main__":
    main()

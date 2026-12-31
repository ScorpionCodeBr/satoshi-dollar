#!/usr/bin/env python3
"""Regtest execution of the guard migration witnesses (item 5, 2026-12-18).

``guard/migration_sighash.py`` closed the sighashes and the witnesses
in labelled emulation and named the verdicts it could not give:
script execution, sigop budget and relay are a node's, and the
prevouts stayed claimed, not chain-verified.  This rehearsal puts
that module's exact transactions in front of Bitcoin Core.  It is
not ``rehearse_buffered_roll.py`` again: that proved the Rust
builder's roll with a driver plain-signing over builder bytes.  Here
the acts are the Python guard's own -- the custodied ledger's
inventoried epoch-0 coins, the successor bundle verified whole by
``verify_buffered_migration_roll``, the exact bytes the ledger
re-derived, sighashes from ``migration_signing_plan`` and witnesses
from ``assemble_migration_witness`` -- with one labelled injection:
the buffered-migration test fixture invents its funding txids, so
this driver first creates the coins the fixture describes on the
regtest chain (the guarded vault at vout 0, the declared P2TR top-up
at vout 1, the holder escrow, the sweep's fee top-up), reads them
back with ``gettxout`` satoshi and script exact, and hands the real
txids to the fixture before any act is built.  Amounts funded are
computed from the terms and then asserted against the act the ledger
judged, never trusted.

Core judges, in order: four rolls it must refuse (every signature
over a top-up mis-stated by one satoshi -- the failure the module
exists to make visible -- an unsigned top-up input, four guards
where the leaf demands five, and 1,000 satoshis moved from the
successor to the change after signing), the honest roll accepted,
mined and read back output by output at the virtual size and fee
the module reported, a below-quorum escrow sweep refused, and the
honest escrow sweep mined -- the two-leaf tree, the CLTV fallback as
the control block's sibling, executed by Core and not only pinned
to the BIP-341 vectors.  The refused variants are hand-assembled
here because the module refuses to assemble them (checked, labelled
a module check, never a Core verdict); the honest bytes are the
module's own, untouched.

Honest bound: the driver holds every labelled test key and
plain-signs the sighashes the plan hands out.  That proves the
transactions -- leaf, control blocks, sighashes, stack order,
sigops, relay, mining -- not the policy act that should produce the
signatures: no guard node signs under decision memory here, no
second rotation mid-drain, script-path top-ups stay refused by the
module, and blocks are made by hand, so no fee market and no relay
between nodes.  Regtest only, throwaway datadir, deterministic test
keys, no real money, no token.
"""
import json, os, shutil, socket, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
for _p in (HERE.parent / "guard" / "tests", HERE.parent / "guard",
           HERE.parent / "coverage", HERE.parent / "funding"):
    sys.path.insert(0, str(_p))

import guard_policy as gp            # noqa: E402  (puts satd-oracle on path)
import bip340                        # noqa: E402
import buffered_guard as bg          # noqa: E402
import buffered_migration as bm      # noqa: E402
import confirmation_tracking as ct   # noqa: E402
import guard_crypto as gc            # noqa: E402
import migration_sighash as ms       # noqa: E402
import taproot_scripts as ts         # noqa: E402
import test_buffered_migration as tb  # noqa: E402
import test_migration_sighash as tms  # noqa: E402  (the tweaked-secret helper)
import vault_migration as vm         # noqa: E402

BITCOIND = shutil.which("bitcoind") or os.path.expanduser("~/.local/bin/bitcoind")
CLI = shutil.which("bitcoin-cli") or os.path.expanduser("~/.local/bin/bitcoin-cli")
FAIL, DONE, TIMES = [], [], {}

def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)
    DONE.append(name)
    if not ok: FAIL.append(name)

def timed(label, call, *args, **kwargs):
    start = time.perf_counter()
    out = call(*args, **kwargs)
    TIMES[label] = time.perf_counter() - start
    return out

def compact(n):
    return bytes([n]) if n < 253 else b"\xfd" + n.to_bytes(2, "little")

def witnessed(raw, stacks):
    """Hand assembly, for the variants the module refuses to build."""
    witness = b"".join(compact(len(s)) + b"".join(
        compact(len(i)) + i for i in s) for s in stacks)
    return raw[:4] + b"\x00\x01" + raw[4:-4] + witness + raw[-4:]

def move_sats(raw, sats):
    """Move ``sats`` from output 0 to the last output, conserved."""
    raw = bytearray(raw); at = 4
    def varint():
        nonlocal at
        n = raw[at]; at += 1
        if n == 253:
            n = int.from_bytes(raw[at:at + 2], "little"); at += 2
        return n
    for _ in range(varint()):
        at += 36; n = varint(); at += n + 4
    offsets = []
    for _ in range(varint()):
        offsets.append(at); at += 8; n = varint(); at += n
    for off, delta in ((offsets[0], -sats), (offsets[-1], sats)):
        value = int.from_bytes(raw[off:off + 8], "little") + delta
        raw[off:off + 8] = value.to_bytes(8, "little")
    return bytes(raw)

def sign(secret, sighash):
    return bip340.schnorr_sign(secret, sighash, b"\x00" * 32)

def guard_sigs(sighash, seats):
    return [{"guard_id": i,
             "signature": sign(tb.WORLD.guard_secrets[i], sighash).hex()}
            for i in seats]

def main():
    started = time.perf_counter()
    with socket.socket() as probe:      # an ephemeral port of our own
        probe.bind(("127.0.0.1", 0)); port = probe.getsockname()[1]
    datadir = tempfile.mkdtemp(prefix="satd-migration-sighash-")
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
        if not s: return None   # bitcoin-cli prints null as nothing
        try: return json.loads(s)
        except (json.JSONDecodeError, RecursionError): return s  # RecursionError: measured 2026-12-31, a reply nested 16,000 deep escaped as a crash instead of this raw-string fallback
    try:
        for _ in range(100):
            try: rpc("getblockcount"); break
            except Exception: time.sleep(0.2)
        rpc("createwallet", "w")
        addr = rpc("getnewaddress", wallet="w")
        rpc("generatetoaddress", 101, addr)

        # The coins the fixture describes, amounts from the terms.
        user = bip340.compressed_pubkey(tb._secret(41))
        hp = bip340.compressed_pubkey(tb._secret(42))
        vault_script = ts.vault_script(tb.WORLD.guard_xonly, user, hp)
        setup = tb.setup_request()
        shares = bg.roll_shares(tb.OLD_TERMS, tb.BUFFER, tb.PRICE)
        new_total = 2 * setup["terms"]["collateral_sats"] + setup["buffer_sats"]
        paid = {k: (0 if 0 < shares[k] <= 330 else shares[k])
                for k in ("hp_leg_sats", "hp_fee_sats", "fund_sats")}
        topup_sats = new_total + sum(paid.values()) + tb.FEE - tb.TOTAL + 500_000
        topup_script = bytes.fromhex(setup["scripts"]["hp_fee"])
        escrow_script = bytes.fromhex(vm.coin_script(
            tb.GENESIS, "holder_escrow",
            bip340.compressed_pubkey(tb._secret(43)).hex(),
            bip340.compressed_pubkey(tb._secret(44)).hex(),
            tb.MATURITY + 180 * tb.DAY))

        def fund(outputs):
            """One confirmed-shape transaction, outputs in the order given."""
            body = "[" + ",".join(
                '{"%s":%d.%08d}' % (rpc("decodescript", s.hex())["address"]
                                    if isinstance(s, bytes) else s,
                                    v // 10**8, v % 10**8)
                for v, s in outputs) + "]"
            raw = rpc("createrawtransaction", "[]", body)
            raw = rpc("fundrawtransaction", raw,
                      json.dumps({"changePosition": len(outputs)}),
                      wallet="w")["hex"]
            raw = rpc("signrawtransactionwithwallet", raw, wallet="w")["hex"]
            return rpc("sendrawtransaction", raw)

        vault_txid = fund([(tb.TOTAL, vault_script)])
        topup_txid = fund([(10_000, addr), (topup_sats, topup_script)])
        escrow_txid = fund([(800_000, escrow_script)])
        fee_txid = fund([(3_000, tb.FUND_SCRIPT)])
        rpc("generatetoaddress", 1, addr)
        coins = [(vault_txid, 0, tb.TOTAL, vault_script),
                 (topup_txid, 1, topup_sats, topup_script),
                 (escrow_txid, 0, 800_000, escrow_script),
                 (fee_txid, 0, 3_000, tb.FUND_SCRIPT)]
        live = []
        for txid, vout, sats, script in coins:
            got = rpc("gettxout", txid, vout)
            live.append(got and round(got["value"] * 1e8) == sats
                        and got["scriptPubKey"]["hex"] == script.hex()
                        and got["confirmations"] >= 1)
        check("prevouts chain-verified by Core, not claimed", all(live),
              f"vault {tb.TOTAL} sats, top-up {topup_sats} at vout 1, "
              f"escrow 800000, fee top-up 3000")

        # The labelled injection: real txids where the fixture invented.
        tb.FUNDING = vault_txid
        invented = tb._txid
        real = {"mig-topup": topup_txid, "escrow": escrow_txid}
        tb._txid = lambda label: real.get(label, invented(label))

        world = tb._World(); world.setUp()
        try:
            _, node, memory, escrow = timed("custodied ledger stocked",
                                            world.stocked)
            ledger = memory.ledger
            roll, _ = timed("successor bundle verified whole",
                            bm.verify_buffered_migration_roll, node, ledger,
                            tb.roll_request(), now=tb.MATURITY)
            sweep = bm.escrow_sweep_body(
                ledger, f"{escrow['txid']}:0",
                {"txid": fee_txid, "vout": 0, "sats": 3_000,
                 "script": tb.FUND_SCRIPT.hex()}, at=tb.MATURITY + tb.DAY)
        finally:
            world.tearDown()
        check("the ledger judged the coins Core holds",
              roll["coin"] == f"{vault_txid}:0"
              and roll["topups"][0]["txid"] == topup_txid
              and roll["topups"][0]["vout"] == 1
              and roll["topups"][0]["sats"] == topup_sats
              and roll["topups"][0]["script"] == topup_script.hex()
              and roll["fee_sats"] == tb.FEE,
              "funded amounts asserted against the judged act")

        plan = timed("roll signing plan (sighashes)",
                     ms.migration_signing_plan, ledger, roll)
        coin_sh = bytes.fromhex(plan["coin_sighash"])
        def roll_signatures(seats=(1, 2, 3, 4, 5)):
            return {"guards": guard_sigs(coin_sh, seats),
                    "user": sign(tb._secret(41), coin_sh).hex(),
                    "hp": sign(tb._secret(42), coin_sh).hex(),
                    "topups": [sign(tms._tweaked(tb._secret(42)), bytes.fromhex(
                        plan["topups"][0]["keypath_sighash"])).hex()]}
        signatures = timed("roll signatures, plain-signed test keys",
                           roll_signatures)
        honest, summary = timed("roll witness assembled and verified",
                                ms.assemble_migration_witness,
                                ledger, roll, signatures)
        raw = bytes.fromhex(roll["tx_hex"])
        stacks = ct.parse_tx_any(honest)["witness"]
        try:
            ms.assemble_migration_witness(ledger, roll,
                                          roll_signatures((1, 2, 3, 4)))
            refused = False
        except gp.GuardError:
            refused = True
        check("module check, not Core: four guards never assemble", refused)

        def verdict(label, tx):
            return timed(label, rpc, "testmempoolaccept",
                         json.dumps([tx.hex()]))[0]

        # Every signature honest over a top-up one satoshi larger than
        # the coin Core holds: policy passes, the chain must not.
        wrong = [(tb.TOTAL, vault_script), (topup_sats + 1, topup_script)]
        leaf = bytes.fromhex(plan["leaf"])
        bad_sh = gc.tapscript_sighash(raw, wrong, 0, leaf)
        bad_stack = [sign(tb._secret(42), bad_sh), sign(tb._secret(41), bad_sh)]
        bad_stack += [b"", b""] + [sign(tb.WORLD.guard_secrets[i], bad_sh)
                                   for i in (5, 4, 3, 2, 1)]
        bad_stack += [leaf, bytes.fromhex(plan["control_block"])]
        variants = [
            ("top-up mis-stated by one satoshi, all signatures over it",
             witnessed(raw, [bad_stack,
                             [sign(tms._tweaked(tb._secret(42)),
                                   ms.keypath_sighash(raw, wrong, 1))]])),
            ("top-up input unsigned", witnessed(raw, [stacks[0], []])),
            ("four guards where the leaf demands five",
             witnessed(raw, [stacks[0][:8] + [b""] + stacks[0][9:],
                             stacks[1]])),
            ("1000 sats moved successor to change after signing",
             witnessed(move_sats(raw, 1_000), stacks)),
        ]
        for name, tx in variants:
            v = verdict(f"Core refusal: {name}", tx)
            check(f"Core refuses the roll: {name}", not v["allowed"],
                  v.get("reject-reason", ""))

        v = verdict("Core testmempoolaccept, honest roll", honest)
        check("Core accepts the module's roll, five guards and both parties",
              v["allowed"], v.get("reject-reason", ""))
        check("Core's size and fee are the module's, and the claimed ones",
              v.get("vsize") == summary["vsize"] == 525
              and round(v["fees"]["base"] * 1e8) == summary["fee_sats"] == 1_000,
              f"Core {v.get('vsize')} vB, module {summary['vsize']} vB, "
              f"fee {summary['fee_sats']} sats "
              f"({summary['fee_milli_sat_per_vbyte'] / 1000:.3f} sat/vB), "
              f"{summary['witnessed_bytes']} witnessed bytes")
        roll_txid = rpc("sendrawtransaction", honest.hex())
        timed("roll mined (one block)", rpc, "generatetoaddress", 1, addr)
        got = rpc("getrawtransaction", roll_txid, "true")
        want = ct.parse_tx_any(raw)
        check("mined roll read back from Core, satoshi and script exact",
              got["confirmations"] >= 1 and got["vsize"] == 525
              and [(i["txid"], i["vout"]) for i in got["vin"]]
                  == [(vault_txid, 0), (topup_txid, 1)]
              and [round(o["value"] * 1e8) for o in got["vout"]]
                  == [v for v, _ in want["outputs"]]
              and [o["scriptPubKey"]["hex"] for o in got["vout"]]
                  == [x.hex() for _, x in want["outputs"]]
              and sum(v for v, _ in want["outputs"]) + 1_000
                  == tb.TOTAL + topup_sats,
              f"{[v for v, _ in want['outputs']]} + 1000 == "
              f"{tb.TOTAL} + {topup_sats}; successor "
              f"{want['outputs'][0][0]} sats at the new set's leaf")
        check("the old coin and the top-up are spent in Core's view",
              rpc("gettxout", vault_txid, 0) is None
              and rpc("gettxout", topup_txid, 1) is None
              and rpc("gettxout", roll_txid, 0) is not None)

        # The escrow sweep: two leaves, the fallback as sibling.
        sweep_plan = timed("sweep signing plan",
                           ms.migration_signing_plan, ledger, sweep)
        sweep_sh = bytes.fromhex(sweep_plan["coin_sighash"])
        sweep_tx, sweep_summary = timed(
            "sweep witness assembled", ms.assemble_migration_witness,
            ledger, sweep,
            {"guards": guard_sigs(sweep_sh, (2, 3, 5, 6, 7)),
             "topups": [sign(tb._secret(40), bytes.fromhex(
                 sweep_plan["topups"][0]["keypath_sighash"])).hex()]})
        sweep_raw = bytes.fromhex(sweep["tx_hex"])
        sweep_stacks = ct.parse_tx_any(sweep_tx)["witness"]
        short = list(sweep_stacks[0]); short[0] = b""   # guard 7 withdrawn
        v = verdict("Core refusal: sweep below quorum",
                    witnessed(sweep_raw, [short, sweep_stacks[1]]))
        check("Core refuses the sweep below quorum", not v["allowed"],
              v.get("reject-reason", ""))
        v = verdict("Core testmempoolaccept, honest sweep", sweep_tx)
        check("Core accepts the two-leaf escrow sweep",
              v["allowed"] and v.get("vsize") == sweep_summary["vsize"]
              and round(v["fees"]["base"] * 1e8) == 3_000
              and len(sweep_stacks[0][-1]) == 65,
              f"Core {v.get('vsize')} vB, module {sweep_summary['vsize']} vB, "
              f"fee 3000 sats, 65-byte control block (fallback sibling)")
        sweep_txid = rpc("sendrawtransaction", sweep_tx.hex())
        timed("sweep mined (one block)", rpc, "generatetoaddress", 1, addr)
        got = rpc("getrawtransaction", sweep_txid, "true")
        check("mined sweep preserves the escrow under the current set",
              got["confirmations"] >= 1 and len(got["vout"]) == 1
              and round(got["vout"][0]["value"] * 1e8) == 800_000
              and got["vout"][0]["scriptPubKey"]["hex"]
                  == ct.parse_tx_any(sweep_raw)["outputs"][0][1].hex()
              and rpc("gettxout", escrow_txid, 0) is None,
              "800000 sats, the declared top-up the whole fee")

        print("\ntimings (shared, contended CPU; one run, not a benchmark):")
        for label, seconds in TIMES.items():
            print(f"  {seconds * 1000:9.1f} ms  {label}")
        print(f"  {(time.perf_counter() - started) * 1000:9.1f} ms  whole rehearsal")
        print(f"\n{len(DONE) - len(FAIL)}/{len(DONE)} checks passed"
              f"{'' if not FAIL else '; FAILURES: ' + str(FAIL)}")
        return 1 if FAIL else 0
    finally:
        try: rpc("stop")
        except Exception: proc.terminate()
        proc.wait(timeout=30); shutil.rmtree(datadir, ignore_errors=True)

if __name__ == "__main__":
    sys.exit(main())

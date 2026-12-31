#!/usr/bin/env python3
"""Regtest proof: confirmation tracking against Bitcoin Core itself.

``funding/confirmation_tracking.py`` is attacked in labelled emulation
by a fake chain with real headers.  This is the same state machine fed
only what a real node hands back -- 80-byte headers, whole block txid
lists, raw mempool bytes -- through the days a funding transaction
actually has: broadcast at a stuck fee, pinned by a stranger's anchor
child, replaced by the honest CPFP child, one confirmation, five
(still not live), six (live, and Core's own count agrees), then the
funding block invalidated and seven empty blocks mined over it, so the
tracker must demote a vault it had declared live; re-mined to depth,
live again with the alarm kept.  A second vault is killed the way
final sequences cannot prevent: a party double-spends its own input
under full RBF, the conflict confirms to depth, and the vault aborts
terminally.

The tracker never reads Core's ``confirmations`` field; this rehearsal
reads it afterwards, as the cross-check.  Honest limits: one node, so
the mempool is one node's view and ``invalidateblock`` is a reorg by
decree, not by competing work; regtest difficulty is the policy bits
named here, and nothing about a live fee market is proved.  All keys
test keys, regtest only, no real funds.

    python3 prototype/regtest/rehearse_confirmation_tracking.py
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
import confirmation_tracking as ct  # noqa: E402
import funding_cpfp as fc  # noqa: E402
import funding_v2 as fv  # noqa: E402
import outcome_v2 as ec  # noqa: E402
import taproot_scripts as ts  # noqa: E402

BITCOIND = shutil.which("bitcoind") or os.path.expanduser("~/.local/bin/bitcoind")
CLI = shutil.which("bitcoin-cli") or os.path.expanduser("~/.local/bin/bitcoin-cli")
N, G = bip340._N, bip340._G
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
    s = int.from_bytes(H("confirm regtest", name), "big") % (N - 1) + 1
    x, y = ec._jac_mul(s, G)
    return (b"\x02" if y % 2 == 0 else b"\x03") + x.to_bytes(32, "big")

USER, HP = pub("user"), pub("hp")
GUARDS = tuple(pub(f"guard-{i}")[1:] for i in range(1, 8))
P2TR = lambda s: b"\x51\x20" + H(s)

def main():
    started = time.time()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    datadir = tempfile.mkdtemp(prefix="satd-confirm-")
    proc = subprocess.Popen([BITCOIND, "-regtest", f"-datadir={datadir}",
                             "-listen=0", "-fallbackfee=0.0001", "-txindex",
                             f"-rpcport={port}"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def rpc(*args, wallet=None, text=False):
        cmd = [CLI, "-regtest", f"-datadir={datadir}", f"-rpcport={port}"]
        if wallet: cmd.append(f"-rpcwallet={wallet}")
        out = subprocess.run(cmd + [str(a) for a in args],
                             capture_output=True, text=True, timeout=120)
        if out.returncode: raise RuntimeError(out.stderr.strip())
        s = out.stdout.strip()
        if text: return s
        try: return json.loads(s)
        except (json.JSONDecodeError, RecursionError): return s  # RecursionError: measured 2026-12-31, a reply nested 16,000 deep escaped as a crash instead of this raw-string fallback

    try:
        for _ in range(1500):
            try: rpc("getblockcount"); break
            except Exception: time.sleep(0.2)
        print(f"Core {rpc('getnetworkinfo')['subversion']} regtest, port {port}",
              flush=True)
        for w in ("miner", "user", "hp", "bumper"):
            rpc("createwallet", w)
        mine = rpc("getnewaddress", wallet="miner")
        rpc("generatetoaddress", 101, mine)

        def tip_time():
            return rpc("getblockheader", rpc("getbestblockhash"))["time"]

        def coin(wallet, sats):
            addr = rpc("getnewaddress", "", "bech32", wallet=wallet)
            return rpc("sendtoaddress", addr, f"{sats / 1e8:.8f}",
                       wallet="miner"), addr, sats

        def settle(pending):
            rpc("generatetoaddress", 1, mine)
            coins = {}
            for owner, (txid, addr, sats) in pending.items():
                tx = rpc("getrawtransaction", txid, "true")
                out = next(o for o in tx["vout"]
                           if o["scriptPubKey"].get("address") == addr)
                coins[owner] = (txid, out["n"], sats,
                                bytes.fromhex(out["scriptPubKey"]["hex"]))
            return coins

        def fresh_script(wallet):
            a = rpc("getnewaddress", "", "bech32", wallet=wallet)
            return bytes.fromhex(rpc("getaddressinfo", a,
                                     wallet=wallet)["scriptPubKey"])

        def make_plan(mint, created, coins, fee=300):
            buffer = fv.policy_buffer_sats(mint * 100_000_000 // 9_000_000)
            terms = fv.VaultTermsV2(
                vault_id=H(USER, HP, *(v.to_bytes(8, "big") for v in
                                       (9_000_000, mint, created))),
                user_pubkey=USER, hp_pubkey=HP, p0_cents=9_000_000,
                mint_cents=mint, created_at=created,
                vault_script=ts.vault_script(GUARDS, USER, HP),
                buffer_sats=buffer,
                settlement_scripts=bc.SettlementScripts(
                    P2TR("a"), P2TR("b"), P2TR("c"), P2TR("d")),
                cet_fee_sats=1_000, guard_xonly=GUARDS)
            return fv.FundingPlan(
                terms,
                tuple(fv.FundingInput(coins[o][0], coins[o][1], coins[o][2],
                                      o, coins[o][3])
                      for o in ("user", "hp")),
                fee, fresh_script("user"), fresh_script("hp"))

        def sign_funding(plan):
            prev = json.dumps([{"txid": i.txid_hex, "vout": i.vout,
                                "scriptPubKey": bytes(i.prev_script).hex(),
                                "amount": i.value_sats / 1e8}
                               for i in plan.inputs])
            signed = plan.raw.hex()
            for w in ("user", "hp"):
                signed = rpc("signrawtransactionwithwallet", signed, prev,
                             wallet=w)["hex"]
            return signed

        def observe(tracker, known):
            """Evidence as a node hands it back; no confirmations field."""
            blocks, raws = [], []
            for h in range(tracker.checkpoint.height + 1,
                           rpc("getblockcount") + 1):
                bh = rpc("getblockhash", h)
                header = bytes.fromhex(rpc("getblockheader", bh, "false",
                                           text=True))
                txids = tuple(rpc("getblock", bh, 1)["tx"])
                blocks.append(ct.BlockEvidence(header, txids))
                raws += [bytes.fromhex(rpc("getrawtransaction", t, text=True))
                         for t in txids if t in known]
            pool = tuple(bytes.fromhex(rpc("getrawtransaction", t, text=True))
                         for t in rpc("getrawmempool"))
            return tracker.observe(ct.ChainEvidence(tuple(blocks),
                                                    tuple(raws)),
                                   ct.MempoolEvidence(pool),
                                   observed_at=int(time.time()))

        policy = ct.TrackingPolicy(expected_bits=ct.REGTEST_BITS)

        # ---- vault A: stuck, pinned, bumped, live, reorged out, live
        c = 1_000_000 * 100_000_000 // 9_000_000
        coins = settle({"user": coin("user", c + 500_000),
                        "hp": coin("hp", c + 400_000),
                        "bumper": coin("bumper", 200_000)})
        plan = make_plan(1_000_000, tip_time(), coins)
        checkpoint = ct.Checkpoint(rpc("getblockcount"),
                                   rpc("getbestblockhash"))
        tracker = ct.FundingTracker(plan, checkpoint, policy)
        known = {plan.txid_hex}
        v = observe(tracker, known)
        check("before broadcast: unseen, not live",
              v["state"] == "broadcast_unseen" and not v["live"],
              f"checkpoint {checkpoint.height}")
        rpc("sendrawtransaction", sign_funding(plan))
        v = observe(tracker, known)
        check("broadcast at 300 sats: 0-conf in Core's mempool, not live",
              v["state"] == "in_mempool" and v["confirmations"] == 0,
              f"txid {plan.txid_hex[:16]}..")

        change = fresh_script("bumper")
        pin = fc.build_anchor_cpfp(plan, (), change, 240)
        raw = bytearray(pin.raw); raw[42:46] = b"\xff\xff\xff\xff"
        rpc("sendrawtransaction", bytes(raw).hex())
        v = observe(tracker, known)
        check("stranger spends the anchor first: pinned, not helped",
              v["state"] == "anchor_pinned" and v["anchor_pin"],
              f"pin {v['anchor_pin'][:16]}..")

        bumper_coin = fc.BumperInput(coins["bumper"][0], coins["bumper"][1],
                                     200_000, coins["bumper"][3])
        child = fc.build_anchor_cpfp(plan, (bumper_coin,), change, 50_000)
        tracker.register_cpfp_child(child.raw)
        known.add(child.txid_hex)
        child_prev = json.dumps([
            {"txid": plan.txid_hex, "vout": child.anchor_vout,
             "scriptPubKey": fv.ANCHOR_SCRIPT.hex(), "amount": 240 / 1e8},
            {"txid": bumper_coin.txid_hex, "vout": bumper_coin.vout,
             "scriptPubKey": bytes(bumper_coin.prev_script).hex(),
             "amount": 200_000 / 1e8}])
        signed_child = rpc("signrawtransactionwithwallet", child.raw.hex(),
                           child_prev, wallet="bumper")["hex"]
        rpc("sendrawtransaction", signed_child)
        v = observe(tracker, known)
        check("honest child replaces the pin: package, still 0-conf",
              v["state"] == "in_mempool_cpfp" and not v["live"],
              f"child {child.txid_hex[:16]}..")

        rpc("generatetoaddress", 1, mine)
        v = observe(tracker, known)
        funding_block = v["block_hash"]
        check("mined: confirming at 1 of 6, exact output checked",
              v["state"] == "confirming" and v["confirmations"] == 1,
              f"height {v['block_height']}")
        rpc("generatetoaddress", 4, mine)
        v = observe(tracker, known)
        try:
            tracker.require_live(); gate = "opened"
        except ct.TrackingError:
            gate = "refused"
        check("five confirmations: the minting gate stays shut",
              v["state"] == "confirming" and v["confirmations"] == 5
              and gate == "refused")
        rpc("generatetoaddress", 1, mine)
        v = observe(tracker, known)
        core = rpc("getrawtransaction", plan.txid_hex, "true")
        vault = rpc("gettxout", plan.txid_hex, 0)
        check("six: live, and Core's own count and UTXO agree",
              v["state"] == "live" and v["confirmations"] == 6
              and core["confirmations"] == 6
              and round(vault["value"] * 1e8) == 22_228_615
              and vault["scriptPubKey"]["hex"]
              == bytes(plan.terms.vault_script).hex(),
              f"tip {v['tip_height']}, vault 22,228,615 sats")

        # A reorg by decree: funding block invalidated, empty blocks over
        # it, funding and child back in the mempool and deliberately not
        # re-mined yet.
        rpc("invalidateblock", funding_block)
        for _ in range(7):
            rpc("generateblock", mine, "[]")
        v = observe(tracker, known)
        check("funding block reorged away: live vault demoted, alarmed",
              v["state"] == "reorged_out" and not v["live"]
              and v["reorg_depth"] == 6 and v["in_mempool"]
              and "funding_reorged_out" in [a["alarm"] for a in v["alarms"]],
              f"depth {v['reorg_depth']}, back in mempool {v['in_mempool']}")
        rpc("generatetoaddress", 1, mine)
        v = observe(tracker, known)
        check("re-mined shallow: confirming again, not forgiven early",
              v["state"] == "confirming" and v["confirmations"] == 1)
        rpc("generatetoaddress", 5, mine)
        v = observe(tracker, known)
        check("depth again in the new chain: live, alarm record kept",
              v["state"] == "live" and v["confirmations"] == 6
              and rpc("getrawtransaction", plan.txid_hex,
                      "true")["confirmations"] == 6
              and len(tracker.alarms) >= 2,
              f"alarms {[a['alarm'] for a in tracker.alarms]}")

        # ---- vault B: a party revokes its own input, full RBF
        c2 = 2_000_000 * 100_000_000 // 9_000_000
        coins2 = settle({"user": coin("user", c2 + 500_000),
                         "hp": coin("hp", c2 + 400_000)})
        plan2 = make_plan(2_000_000, tip_time(), coins2)
        tracker2 = ct.FundingTracker(
            plan2, ct.Checkpoint(rpc("getblockcount"),
                                 rpc("getbestblockhash")), policy)
        rpc("sendrawtransaction", sign_funding(plan2))
        v = observe(tracker2, {plan2.txid_hex})
        check("second vault broadcast: 0-conf", v["state"] == "in_mempool")

        u = coins2["user"]
        back = rpc("getnewaddress", "", "bech32", wallet="user")
        repl = rpc("createrawtransaction",
                   json.dumps([{"txid": u[0], "vout": u[1]}]),
                   json.dumps({back: round((u[2] - 100_000) / 1e8, 8)}))
        repl = rpc("signrawtransactionwithwallet", repl, wallet="user")["hex"]
        conflict_txid = rpc("sendrawtransaction", repl)
        v = observe(tracker2, {plan2.txid_hex, conflict_txid})
        check("full RBF: funding evicted, double-spend seen by its bytes",
              v["state"] == "double_spend_in_mempool"
              and v["conflict_txid"] == conflict_txid
              and plan2.txid_hex not in rpc("getrawmempool"),
              f"conflict {conflict_txid[:16]}..")
        rpc("generatetoaddress", 6, mine)
        v = observe(tracker2, {plan2.txid_hex, conflict_txid})
        check("conflict at depth: aborted, Core agrees, vault never existed",
              v["state"] == "aborted_double_spend" and not v["live"]
              and rpc("getrawtransaction", conflict_txid,
                      "true")["confirmations"] == 6
              and rpc("gettxout", plan2.txid_hex, 0) in (None, ""))

        # ---- forged evidence over real headers
        blocks = []
        for h in range(tracker2.checkpoint.height + 1,
                       rpc("getblockcount") + 1):
            bh = rpc("getblockhash", h)
            blocks.append(ct.BlockEvidence(
                bytes.fromhex(rpc("getblockheader", bh, "false", text=True)),
                tuple(rpc("getblock", bh, 1)["tx"])))
        forged = list(blocks)
        forged[0] = ct.BlockEvidence(
            blocks[0].header, blocks[0].txids + (plan2.txid_hex,))
        fresh = ct.FundingTracker(plan2, tracker2.checkpoint, policy)
        try:
            fresh.observe(ct.ChainEvidence(tuple(forged), (plan2.raw,)),
                          observed_at=int(time.time()))
            verdict = "accepted"
        except ct.TrackingError as exc:
            verdict = str(exc)
        check("funding txid slipped into a real block: merkle refuses it",
              "merkle" in verdict, verdict[:90])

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

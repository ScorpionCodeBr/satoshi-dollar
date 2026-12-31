#!/usr/bin/env python3
"""The theft tribunal end to end: a real theft, punished by arithmetic.

One run, in the order the design demands (THEFT_TRIBUNAL.md section 2),
because a rehearsal that registers after the crime proves nothing:

  1. A real Bitcoin Core regtest node and a local contract chain
     (anvil). The relay is deployed on a regtest checkpoint; seven
     judges lock bonds in the tribunal.
  2. Each vault's funding transaction is BUILT and signed but NOT
     broadcast, so its outpoint is known while the vault still holds
     nothing. The authorized set (603 pre-signed CET outcomes, 601
     distinct transactions, plus the initial refund) is enumerated by
     the Rust code that builds the vault, committed to a sorted Merkle
     root, registered, and consented to by every judge individually.
     Only then is the funding transaction broadcast. The script checks
     Core has never seen the funding txid before the vault is active.
  3. One vault settles honestly through a pre-signed CET. The other is
     stolen: user + hedge provider + five guards (0, 2, 3, 5, 6, not a
     contiguous set) plain-signing live a transaction that pays
     themselves. Core accepts it -- that is the real theft, not a
     simulation of one. Four guards are shown rejected first.
  4. Headers are relayed as they come. A proof below the confirmation
     depth is refused. After twelve confirmations a presenter who is
     not a judge proves the theft: SPV inclusion, the coinbase witness
     commitment binding the witness to the block, sorted-tree
     non-membership. The contract reads the signers off the witness
     slots and LODGES the case against the relay tip it stood on.
     Nothing is slashed yet: finalizing inside the challenge window
     is refused, challenging a chain that is still heaviest is
     refused, and only after the window does a stranger finalize.
  5. Verified to the wei: the five signing judges slashed in full, the
     two silent judges (1 and 4) untouched, the presenter's bounty,
     the beneficiaries compensated pro-rata to the full coverage, the
     remainder reserved, the contract balance accounting for all of it.
  6. Negatives, same run: the honest CET cannot be proved a theft
     (the closest forged non-membership pair fails the strict
     inequality), a flipped Merkle sibling fails, one changed witness
     byte fails, a repeated proof fails, and a silent judge cannot
     withdraw before the unbonding delay OR before the liability he
     consented to ends -- and can, after both clocks.

REHEARSAL PARAMETERS ARE NOT SECURITY PARAMETERS. Six confirmations, a
seven-day unbonding delay and a sixty-day liability exist so one run
can cross them; the recommended production numbers (144 confirmations,
45-day unbonding, 18-day challenge window; two days here) are in
THEFT_TRIBUNAL.md section 5 and must never be quoted from here. Bond
and coverage amounts are local test units chosen to model the security
profile's shape -- five signing judges hold 100 against 60 of summed
coverage over both vaults, at least the 1.5 safety factor -- not a
price for anything.

No new dependencies: JSON-RPC over urllib, and a small ABI encoder
whose types and selectors are read from the compiler's own artifacts,
so this script cannot disagree with the contracts about their
interface. Regtest and a local chain only; deterministic test keys;
no real money, nothing deployed.

Honest limits, unchanged by a passing run: the escrow's authorized
payout set still has no trustless commitment, so a false price signed
once settling through a committed CET into the escrow remains outside
this court; live-signed legitimate spends (refund updates, the
cooperative roll) would read as theft; beneficiaries are static at
registration; SPV assumes the heaviest chain is valid and the relay
is kept current. What closes here is the direct unauthorized spend.
"""
import argparse, json, os, shutil, subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from btc_proof import GUARD_SLOTS, RegtestCore, extract_spv, parse_tx
from rehearse_tribunal_btc import Checks, authorized_for, example, witness_info

CONTRACTS = os.path.join(os.path.dirname(HERE), "judges", "contracts")
FORGE = shutil.which("forge") or os.path.expanduser("~/.foundry/bin/forge")
ANVIL = shutil.which("anvil") or os.path.expanduser("~/.foundry/bin/anvil")
# Regtest proof-of-work limit, as the contract tests state it.
REGTEST_POW_LIMIT = 0x7FFFFF0000000000000000000000000000000000000000000000000000000000

ETH = 10**18
BOND = 20 * ETH            # per judge, local test units
COVERAGE = 30 * ETH        # per vault; 5 x 20 = 100 >= 1.5 x (30 + 30)
SHARES = (5000, 3000, 2000)
BOUNTY_BPS = 100           # EXAMPLE, as in the contract's comments
MIN_CONFIRMATIONS = 6      # rehearsal only -- see the docstring
UNBONDING_DELAY = 7 * 86_400
CHALLENGE_WINDOW = 2 * 86_400  # rehearsal only; 18 days recommended
LIABILITY = 60 * 86_400
COALITION = (0, 2, 3, 5, 6)
SILENT = (1, 4)

# ---------------------------------------------------------------- ABI
# Just the types these contracts use. Selectors and signatures come
# from the forge artifacts, never from memory.

def _split_types(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "([": depth += 1
        elif ch in ")]": depth -= 1
        if ch == "," and depth == 0:
            out.append(cur); cur = ""
        else:
            cur += ch
    if cur: out.append(cur)
    return out

def _dynamic(t):
    if t.endswith("[]") or t == "bytes": return True
    if t.startswith("("): return any(_dynamic(x) for x in _split_types(t[1:-1]))
    return False

def _static_size(t):
    if t.startswith("("):
        return sum(_static_size(x) for x in _split_types(t[1:-1]))
    return 32

def _word(n): return int(n).to_bytes(32, "big")

def abi_encode(types, values):
    head_size = sum(32 if _dynamic(t) else _static_size(t) for t in types)
    head, tail = b"", b""
    for t, v in zip(types, values, strict=True):
        if _dynamic(t):
            head += _word(head_size + len(tail))
            tail += _encode_one(t, v)
        else:
            head += _encode_one(t, v)
    return head + tail

def _encode_one(t, v):
    if t.startswith("("):
        return abi_encode(_split_types(t[1:-1]), v)
    if t.endswith("[]"):
        inner = t[:-2]
        return _word(len(v)) + abi_encode([inner] * len(v), v)
    if t == "bytes":
        return _word(len(v)) + v + bytes(-len(v) % 32)
    if t == "bytes32":
        assert len(v) == 32, "bytes32 is 32 bytes"
        return v
    if t == "address":
        return _word(int(v, 16))
    if t == "bool":
        return _word(1 if v else 0)
    if t.startswith("uint"):
        return _word(v)
    raise ValueError(f"ABI type this rehearsal does not use: {t}")

class Contract:
    """A deployed contract, called through its compiler artifact."""

    def __init__(self, evm, name, address=None):
        with open(os.path.join(CONTRACTS, "out", f"{name}.sol",
                               f"{name}.json")) as f:
            try:
                self.artifact = json.load(f)
            except RecursionError:
                # Measured 2026-12-31: a compiler artifact nested
                # 16,000 deep escaped as a raw RecursionError.
                raise RuntimeError(
                    f"{name}: compiler artifact JSON nesting too deep"
                ) from None
        self.evm, self.name, self.address = evm, name, address
        self.methods = {}
        for sig, selector in self.artifact["methodIdentifiers"].items():
            fn, _, args = sig.partition("(")
            self.methods[fn] = (selector, _split_types(args[:-1]) if args[:-1] else [])

    def deploy(self, sender, types, values):
        data = bytes.fromhex(self.artifact["bytecode"]["object"][2:])
        data += abi_encode(types, values)
        receipt = self.evm.send(sender, None, data)
        assert receipt["status"] == 1, f"{self.name} deployment reverted"
        self.address = receipt["contractAddress"]
        return receipt

    def _data(self, fn, values):
        selector, types = self.methods[fn]
        return bytes.fromhex(selector) + abi_encode(types, values)

    def send(self, sender, fn, *values, value=0):
        return self.evm.send(sender, self.address, self._data(fn, values), value)

    def call(self, fn, *values):
        """Return data as a list of 32-byte words; callers read the
        fields they asked for, which are all static in these views."""
        raw = self.evm.rpc("eth_call",
                           {"to": self.address,
                            "data": "0x" + self._data(fn, values).hex()},
                           "latest")
        data = bytes.fromhex(raw[2:])
        return [data[i:i + 32] for i in range(0, len(data), 32)]

    def uint(self, fn, *values): return int.from_bytes(self.call(fn, *values)[0], "big")

# ---------------------------------------------------------------- EVM

class LocalChain:
    def __init__(self, port=8662):
        self.url = f"http://127.0.0.1:{port}"
        self.port, self.proc, self._id = port, None, 0

    def __enter__(self):
        self.proc = subprocess.Popen(
            [ANVIL, "--port", str(self.port), "--accounts", "16", "--silent"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                self.accounts = self.rpc("eth_accounts"); return self
            except Exception:
                time.sleep(0.2)
        raise RuntimeError("local chain did not come up")

    def __exit__(self, *exc):
        if self.proc: self.proc.terminate(); self.proc.wait(timeout=10)

    def rpc(self, method, *params):
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id,
                           "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(self.url, body,
                                     {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            try:
                out = json.load(r)
            except RecursionError:
                # Measured 2026-12-31: a node reply nested 16,000
                # deep escaped as a raw RecursionError.
                raise RuntimeError(
                    f"{method}: node reply JSON nesting too deep"
                ) from None
        if "error" in out: raise RuntimeError(f"{method}: {out['error']}")
        return out["result"]

    def send(self, sender, to, data, value=0):
        tx = {"from": sender, "data": "0x" + data.hex(),
              "value": hex(value), "gas": hex(10_000_000)}
        if to: tx["to"] = to
        txid = self.rpc("eth_sendTransaction", tx)
        for _ in range(100):
            receipt = self.rpc("eth_getTransactionReceipt", txid)
            if receipt: break
            time.sleep(0.1)
        return {"status": int(receipt["status"], 16),
                "gas": int(receipt["gasUsed"], 16),
                "gas_cost": int(receipt["gasUsed"], 16)
                            * int(receipt["effectiveGasPrice"], 16),
                "contractAddress": receipt.get("contractAddress")}

    def balance(self, address):
        return int(self.rpc("eth_getBalance", address, "latest"), 16)

    def now(self):
        return int(self.rpc("eth_getBlockByNumber", "latest", False)["timestamp"], 16)

    def advance(self, seconds):
        self.rpc("evm_increaseTime", seconds)
        self.rpc("evm_mine")

# ------------------------------------------------------------- rehearsal

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--btc-port", type=int, default=29631)
    ap.add_argument("--evm-port", type=int, default=8662)
    args = ap.parse_args()
    c = Checks()
    gas = []   # (label, units), measured in this run, printed at the end

    subprocess.run([FORGE, "build", "--offline"], cwd=CONTRACTS,
                   capture_output=True, check=True)
    info = witness_info()

    with RegtestCore(port=args.btc_port) as core, \
            LocalChain(port=args.evm_port) as evm:
        rpc = core.rpc
        rpc("createwallet", "w")
        miner = rpc("getnewaddress", wallet="w")
        rpc("generatetoaddress", 101, miner)
        checkpoint = core.header_at(101)

        keeper, presenter = evm.accounts[0], evm.accounts[8]
        judges = evm.accounts[1:8]
        beneficiaries = evm.accounts[9:12]

        relay = Contract(evm, "HeaderRelay")
        r = relay.deploy(keeper,
                         ["uint256", "bytes", "uint32", "uint256", "bool"],
                         [101, bytes.fromhex(checkpoint["raw_hex"]), 0,
                          REGTEST_POW_LIMIT, True])
        gas.append(("deploy relay (once)", r["gas"]))
        tribunal = Contract(evm, "TheftTribunal")
        r = tribunal.deploy(keeper,
                            ["address", "uint256", "uint256", "uint256",
                             "uint256"],
                            [relay.address, MIN_CONFIRMATIONS,
                             UNBONDING_DELAY, BOUNTY_BPS,
                             CHALLENGE_WINDOW])
        gas.append(("deploy tribunal (once)", r["gas"]))
        c.check("relay stands on the regtest checkpoint",
                relay.uint("tipHeight") == 101
                and relay.call("checkpointHash")[0].hex()
                    == checkpoint["hash_internal"])

        lock_gas = []
        for j in judges:
            r = tribunal.send(j, "lockBond", value=BOND)
            assert r["status"] == 1
            lock_gas.append(r["gas"])
        gas.append(("lock bond, each judge", lock_gas[0]))
        c.check("seven judges locked 20 each before any vault existed",
                all(int.from_bytes(tribunal.call("judges", j)[0], "big") == BOND
                    for j in judges),
                f"gas {min(lock_gas)}-{max(lock_gas)}")
        liability_end = evm.now() + LIABILITY

        def register_then_fund(label):
            """Section 2's order, enforced by construction: build and
            sign the funding transaction, register and consent while
            Core has never seen it, broadcast only when active."""
            total = info["total_sats"]
            raw = rpc("createrawtransaction", "[]",
                      json.dumps({info["vault_address"]: f"{total/1e8:.8f}"}))
            raw = rpc("fundrawtransaction", raw, wallet="w")["hex"]
            signed = rpc("signrawtransactionwithwallet", raw, wallet="w")
            assert signed["complete"], "funding transaction did not sign"
            decoded = rpc("decoderawtransaction", signed["hex"])
            txid = decoded["txid"]
            vout = next(o["n"] for o in decoded["vout"]
                        if o["scriptPubKey"].get("address")
                        == info["vault_address"])
            try:
                rpc("getrawtransaction", txid)
                unseen = False
            except RuntimeError:
                unseen = True
            authorized, meta = authorized_for(txid, vout)
            vault_id = tribunal.uint("vaultCount")
            r = tribunal.send(keeper, "registerVault", (
                bytes.fromhex(txid)[::-1], vout,
                bytes.fromhex(meta["root"]), judges,
                [GUARD_SLOTS[i] for i in range(7)],
                bytes.fromhex(info["leaf_sha256"]),
                info["witness_items"], info["guard_threshold"],
                beneficiaries, list(SHARES), COVERAGE, BOND, liability_end))
            assert r["status"] == 1, "registration reverted"
            gas.append((f"register vault ({label})", r["gas"]))
            confirm_gas = []
            for j in judges:
                r = tribunal.send(j, "confirmVault", vault_id)
                assert r["status"] == 1, "consent reverted"
                confirm_gas.append(r["gas"])
            gas.append((f"confirm vault, each judge ({label}, first)",
                        confirm_gas[0]))
            state = tribunal.call("getVault", vault_id)
            c.check(f"{label} vault active by seven consents while Core "
                    "had never seen its funding transaction",
                    unseen and int.from_bytes(state[6], "big") == 1
                    and int.from_bytes(state[5], "big") == 7,
                    f"root over {meta['distinct_txids']} distinct txids "
                    f"({meta['cet_outcomes']} CET outcomes + refund), "
                    f"confirm gas {min(confirm_gas)}-{max(confirm_gas)}")
            assert rpc("sendrawtransaction", signed["hex"]) == txid
            rpc("generatetoaddress", 1, miner)
            return {"id": vault_id, "utxo": (txid, vout),
                    "authorized": authorized, "meta": meta}

        legit = register_then_fund("honest")
        theft_vault = register_then_fund("stolen")

        def dummies(n):
            for _ in range(n):
                rpc("sendtoaddress", rpc("getnewaddress", wallet="w"),
                    "0.00100000", wallet="w")

        relayed_to = 101
        def relay_headers(label):
            nonlocal relayed_to
            tip = rpc("getblockcount")
            if tip == relayed_to: return
            headers = core.headers(relayed_to + 1, tip)
            r = relay.send(keeper, "submitHeaders",
                           [bytes.fromhex(h["raw_hex"]) for h in headers])
            assert r["status"] == 1, "header batch reverted"
            gas.append((f"submit {len(headers)} headers ({label})", r["gas"]))
            gas.append((f"  per header in that batch",
                        round(r["gas"] / len(headers))))
            relayed_to = tip
            assert relay.uint("tipHeight") == tip

        # The honest vault settles through a committed CET.
        cet = example("spend", "cet", *legit["utxo"])
        c.check("honest CET txid is in the committed set",
                bytes.fromhex(cet["txid_internal"]) in legit["authorized"],
                f"signers {cet['guard_signers']}")
        dummies(3)
        cet_txid = rpc("sendrawtransaction", cet["tx_hex"])
        rpc("generatetoaddress", 1, miner)
        relay_headers("funding and honest settlement")

        # The theft. Four guards cannot; five, with the pair, can.
        four = example("spend", "theft_4guards", *theft_vault["utxo"])
        v = rpc("testmempoolaccept", json.dumps([four["tx_hex"]]))[0]
        c.check("Core rejects the theft with four guards", not v["allowed"],
                v.get("reject-reason", ""))
        theft = example("spend", "theft_coalition", *theft_vault["utxo"],
                        ",".join(map(str, COALITION)))
        v = rpc("testmempoolaccept", json.dumps([theft["tx_hex"]]))[0]
        c.check("Core ACCEPTS user+provider+5 guards paying themselves "
                "(the real theft)", v["allowed"],
                f"guards {theft['guard_signers']}")
        c.check("theft txid is outside the set committed before funding",
                bytes.fromhex(theft["txid_internal"])
                not in theft_vault["authorized"])
        dummies(5)
        theft_txid = rpc("sendrawtransaction", theft["tx_hex"])
        rpc("generatetoaddress", 2, miner)   # theft block + one

        def proof(vault, spend, pair, raw=None, siblings=None):
            return (vault["id"],
                    raw if raw is not None else bytes.fromhex(spend["raw_tx_hex"]),
                    next(i for i, x in enumerate(spend["inputs"])
                         if x["prev_txid_display"] == vault["utxo"][0]
                         and x["vout"] == vault["utxo"][1]),
                    bytes.fromhex(spend["block_hash_internal"]),
                    [bytes.fromhex(p) for p in
                     (siblings or spend["tx_merkle_proof"])],
                    spend["tx_index"],
                    [bytes.fromhex(p) for p in spend["wtxid_merkle_proof"]],
                    bytes.fromhex(spend["coinbase_raw_hex"]),
                    [bytes.fromhex(p) for p in spend["coinbase_merkle_proof"]],
                    bytes.fromhex(pair["pred_txid_internal"]),
                    pair["pred_index"],
                    [bytes.fromhex(p) for p in pair["pred_proof"]],
                    bytes.fromhex(pair["succ_txid_internal"]),
                    [bytes.fromhex(p) for p in pair["succ_proof"]])

        spend = extract_spv(core, theft_txid)
        pair = theft_vault["authorized"].non_membership(
            bytes.fromhex(spend["txid_internal"]))
        relay_headers("theft block and one more")
        r = tribunal.send(presenter, "proveTheft", proof(theft_vault, spend, pair))
        c.check("proof below the confirmation depth is refused "
                "(2 of the rehearsal's 6)", r["status"] == 0)

        rpc("generatetoaddress", 10, miner)  # twelve confirmations
        relay_headers("confirmations")
        c.check("relay counts twelve confirmations on the heaviest chain",
                relay.uint("confirmationsOf",
                           bytes.fromhex(spend["block_hash_internal"])) == 12,
                f"theft block {spend['block_height']}, "
                f"{spend['block_tx_count']} transactions, theft at index "
                f"{spend['tx_index']}")

        # Negatives before the sentence, so each fails on its own merit.
        cet_spend = extract_spv(core, cet_txid)
        forged = legit["authorized"].forged_pair_for_member(
            bytes.fromhex(cet_spend["txid_internal"]))
        r = tribunal.send(presenter, "proveTheft", proof(legit, cet_spend, forged))
        c.check("honest CET cannot be proved a theft (closest forged "
                "pair refused)", r["status"] == 0)
        siblings = list(spend["tx_merkle_proof"])
        s = bytearray(bytes.fromhex(siblings[0])); s[0] ^= 1
        siblings[0] = bytes(s).hex()
        r = tribunal.send(presenter, "proveTheft",
                          proof(theft_vault, spend, pair, siblings=siblings))
        c.check("one flipped Merkle sibling is refused", r["status"] == 0)
        raw = bytearray(bytes.fromhex(spend["raw_tx_hex"]))
        sig = parse_tx(bytes(raw))["witness"][0][GUARD_SLOTS[COALITION[0]]]
        raw[bytes(raw).index(sig)] ^= 1
        r = tribunal.send(presenter, "proveTheft",
                          proof(theft_vault, spend, pair, raw=bytes(raw)))
        c.check("one changed witness byte is refused (attribution "
                "cannot be edited past the coinbase commitment)",
                r["status"] == 0)
        c.check("no bond moved for any refused proof",
                all(int.from_bytes(tribunal.call("judges", j)[0], "big") == BOND
                    for j in judges))

        # The sentence, presented by a stranger to the judge set.
        seized = len(COALITION) * BOND
        bounty = seized * BOUNTY_BPS // 10_000
        reserve = seized - bounty - COVERAGE
        before = evm.balance(presenter)
        r = tribunal.send(presenter, "proveTheft", proof(theft_vault, spend, pair))
        gas.append(("prove theft, lodged (attributed, 12 confirmations)",
                    r["gas"]))
        lodge_gas_cost = r["gas_cost"]
        c.check("THEFT PROVEN AND LODGED, by a presenter who is not a "
                "judge, and no bond has moved yet", r["status"] == 1
                and all(int.from_bytes(tribunal.call("judges", j)[0], "big")
                        == BOND for j in judges),
                f"gas {r['gas']:,}")
        r = tribunal.send(keeper, "finalizeTheft", theft_vault["id"])
        c.check("finalizing inside the challenge window is refused",
                r["status"] == 0)
        r = tribunal.send(keeper, "challengeTheft", theft_vault["id"])
        c.check("challenging the chain that is still heaviest is refused",
                r["status"] == 0)
        evm.advance(CHALLENGE_WINDOW + 1)
        r = tribunal.send(keeper, "finalizeTheft", theft_vault["id"])
        gas.append(("finalize theft after the window", r["gas"]))
        c.check("sentence executed after the window, finalized by "
                "somebody who is not the presenter", r["status"] == 1,
                f"gas {r['gas']:,}")
        c.check("bounty owed to the presenter, not the finalizer "
                "(1% of 100 seized)",
                tribunal.uint("bountyOwed", presenter) == bounty
                and tribunal.uint("bountyOwed", keeper) == 0,
                f"{bounty / ETH:g} test units")
        r = tribunal.send(presenter, "withdrawBounty")
        c.check("presenter bounty pulled to the wei",
                r["status"] == 1 and evm.balance(presenter) - before
                + lodge_gas_cost + r["gas_cost"] == bounty)
        judge_state = [tribunal.call("judges", j) for j in judges]
        c.check("signing judges 0,2,3,5,6 slashed in full and marked",
                all(int.from_bytes(judge_state[i][0], "big") == 0
                    and int.from_bytes(judge_state[i][3], "big") == 1
                    and tribunal.uint("wasSlashedFor", theft_vault["id"],
                                      judges[i]) == 1
                    for i in COALITION))
        c.check("silent judges 1 and 4 untouched, to the wei",
                all(int.from_bytes(judge_state[i][0], "big") == BOND
                    and int.from_bytes(judge_state[i][3], "big") == 0
                    and tribunal.uint("wasSlashedFor", theft_vault["id"],
                                      judges[i]) == 0
                    for i in SILENT))
        state = tribunal.call("getVault", theft_vault["id"])
        c.check("incident attributed, not collective; theft txid and "
                "full-coverage compensation fixed at slash time",
                int.from_bytes(state[7], "big") == 1
                and int.from_bytes(state[8], "big") == 0
                and state[9].hex() == spend["txid_internal"]
                and int.from_bytes(state[10], "big") == COVERAGE)
        c.check("remainder reserved for what the same keys can still reach",
                tribunal.uint("reservePool") == reserve,
                f"{reserve / ETH:g} of {seized / ETH:g} seized")
        r = tribunal.send(presenter, "proveTheft", proof(theft_vault, spend, pair))
        c.check("the same proof a second time is refused (one incident "
                "per vault)", r["status"] == 0)

        claim_gas = []
        paid_ok = True
        for b, share in zip(beneficiaries, SHARES, strict=True):
            before = evm.balance(b)
            r = tribunal.send(b, "claimCompensation", theft_vault["id"])
            claim_gas.append(r["gas"])
            paid_ok &= (r["status"] == 1 and evm.balance(b) - before
                        + r["gas_cost"] == COVERAGE * share // 10_000)
        gas.append(("claim compensation, each beneficiary (first)", claim_gas[0]))
        c.check("beneficiaries compensated pro-rata to the wei, "
                "15 + 9 + 6 = the full 30 of coverage", paid_ok,
                f"claim gas {min(claim_gas)}-{max(claim_gas)}")
        c.check("contract balance accounts for every unit: silent bonds "
                "40 + reserve 69",
                evm.balance(tribunal.address) == 2 * BOND + reserve)

        # Both unbonding clocks, on a judge who did nothing wrong.
        honest = judges[SILENT[0]]
        r = tribunal.send(honest, "requestUnbonding")
        gas.append(("request unbonding", r["gas"]))
        r = tribunal.send(honest, "withdrawBond")
        c.check("withdrawal before the unbonding delay is refused",
                r["status"] == 0)
        evm.advance(UNBONDING_DELAY + 86_400)
        r = tribunal.send(honest, "withdrawBond")
        c.check("delay served but liability still live: refused again "
                "(the second clock)", r["status"] == 0)
        evm.advance(LIABILITY)   # comfortably past the liability end
        before = evm.balance(honest)
        r = tribunal.send(honest, "withdrawBond")
        gas.append(("withdraw bond after both clocks", r["gas"]))
        c.check("honest judge leaves whole once both clocks have run",
                r["status"] == 1
                and evm.balance(honest) - before + r["gas_cost"] == BOND)

    print("\ngas measured in this run (local chain, optimizer on):")
    for label, units in gas:
        print(f"  {label:<52} {units:>10,}")
    passed = sum(ok for _, ok in c.results)
    print(f"\n{passed}/{len(c.results)} PASS")
    return 1 if c.failed else 0

if __name__ == "__main__":
    sys.exit(main())

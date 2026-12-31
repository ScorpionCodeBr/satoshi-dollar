#!/usr/bin/env python3
"""WP5 rehearsal on a local regtest node (PHASE1_PLAN.md WP5).

Signet acceptance started 2026-12-14/15 (wallets funded, WP1 test
payment confirmed; vault leg next at a smaller notional). This
rehearses the exact WP5 on-chain leg where coins are free: a throwaway regtest
bitcoind in a temp datadir, and the full canonical roll chain
$90,000 -> $117,000 -> $81,000 (WP5 steps 1-4):

1. Vault 1 (P0 $90,000): user and HP each lock C = 11,111,111 sats
   to the vault P2TR address in its own transaction (spec section
   3), then the two-input CET for the +30% roll trigger settles it
   (user 8,547,009 / HP 13,675,213 sats, fee from the HP share).
   A negative control runs first: the same CET adapted with a
   neighbouring-step attestation must be rejected by testmempoolaccept.
2. Roll 1: each side re-locks C2 = 8,547,008 sats into vault 2
   (P0 $117,000) spending its CET payout output (spec section 4.3
   step 4); the HP withdraws the excess as change.
3. Vault 2 settles at an attested $81,000. The nearest CET grid
   step is $80,730, not $81,000, so the user is paid 12,386,969
   sats ($10,033.44 at $81,000) — the section 4.2 quantization
   error, measured on-chain. simulate.py's roll_chain figure
   (-$153.85 HP net P&L) is exact-price accounting; the on-chain
   chain cannot reproduce it to the cent, and this rehearsal
   decomposes the difference (quantization + HP-borne fees).
4. Roll 2: each side re-locks C3 = 12,345,679 sats into vault 3
   (P0 $81,000); the HP tops up the shortfall from its wallet.
5. Refund leg (dead-oracle timeout, spec sections 4.3/5.5): the
   refund co-signed at setup for vault 3 must be non-final before
   its locktime height and confirm after it, returning each side
   C3 minus its 106-sat fee share (212 vB at 1 sat/vB, split
   50/50). Until this leg, the refund existed only as library code
   and unit tests — never under consensus rules.
6. Partial-funding leg (spec section 3 failure mode): the user
   locks C3 alone and the HP never funds, so the joint refund and
   every CET spend a second UTXO that does not exist. The user's
   partial refund, co-signed at setup, must be non-final before
   its locktime and then confirm returning C3 minus its fee —
   the only exit for a lone lock.

Same test keys every leg, so every vault has the same funding
address (the MuSig2 aggregate is a pure function of the two party
keys). That is the Phase 1 shape — one user, one HP — and it links
the legs on-chain; fresh keys per vault are a Phase 2 privacy
question, recorded in PHASE1_PLAN.md WP5.

This proves the transaction shapes and witnesses validate and
confirm under real consensus rules, and that the roll chain's
satoshi flows match the ledger math. It does NOT prove anything
about Signet: different chain, test keys 1/2/3, no faucet, no
public broadcast. WP5 itself is under way on Signet.

Usage: python3 prototype/regtest/rehearse_wp5.py [--keep-datadir]
Exit code 0 only if every check passes.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROTOTYPE = os.path.dirname(HERE)
REPO = os.path.dirname(PROTOTYPE)
sys.path.insert(0, REPO)
from simulate import roll_chain  # noqa: E402  (exact-price reference)

MINT_CENTS = 1_000_000  # $10,000
# (P0 cents, attested P1 cents, collateral/side, CET grid price
# cents, CET user sats, CET HP sats before fee) per leg. Leg 1 is
# the +30% section 8 row; leg 2 attests $81,000 but settles on
# the $80,730 grid step (step 38 of vault 2's grid).
LEGS = [
    (9_000_000, 11_700_000, 11_111_111, 11_700_000, 8_547_008, 13_675_214),
    (11_700_000, 8_100_000, 8_547_008, 8_073_000, 12_386_968, 4_707_048),
]
C3_SATS = 12_345_679  # collateral per side at P0 $81,000
CET_FEE_SATS = 212  # 212 vB signed CET at 1 sat/vB, from HP share
REFUND_FEE_PER_SIDE_SATS = 106  # 212 vB signed refund, split 50/50
PARTIAL_REFUND_FEE_SATS = 200  # 111 vB signed partial refund; fee headroom
RELOCK_FEE_SATS = 200  # one-input relock (payout output only)
RELOCK_FEE_2IN_SATS = 300  # two-input relock (payout + wallet UTXO)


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
        [CARGO, "run", "--quiet", "--example", "regtest_cet", "--",
         *[str(a) for a in args]],
        cwd=PROTOTYPE,
    )
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def wif(secret_byte):
    """Regtest WIF for the public test secrets 1 and 2."""
    payload = b"\xef" + secret_byte.to_bytes(32, "big") + b"\x01"
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    raw = payload + checksum
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(raw, "big")
    encoded = ""
    while n:
        n, r = divmod(n, 58)
        encoded = alphabet[r] + encoded
    return "1" * (len(raw) - len(raw.lstrip(b"\x00"))) + encoded


def descriptor_checksum(desc):
    """BIP 380 descriptor checksum. Needed because
    getdescriptorinfo strips private keys from its output, so the
    tr(WIF) descriptor must be checksummed locally."""
    input_charset = (
        "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!"
        "^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
    )
    checksum_charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

    def polymod(c, val):
        c0 = c >> 35
        c = ((c & 0x7FFFFFFFF) << 5) ^ val
        if c0 & 1:
            c ^= 0xF5DEE51989
        if c0 & 2:
            c ^= 0xA9FDCA3312
        if c0 & 4:
            c ^= 0x1BAB10E32D
        if c0 & 8:
            c ^= 0x3706B1677A
        if c0 & 16:
            c ^= 0x644D626FFD
        return c

    c, cls, clscount = 1, 0, 0
    for ch in desc:
        pos = input_charset.find(ch)
        if pos == -1:
            raise SystemExit(f"descriptor character {ch!r} not in BIP 380 charset")
        c = polymod(c, pos & 31)
        cls = cls * 3 + (pos >> 5)
        clscount += 1
        if clscount == 3:
            c = polymod(c, cls)
            cls, clscount = 0, 0
    if clscount:
        c = polymod(c, cls)
    for _ in range(8):
        c = polymod(c, 0)
    c ^= 1
    return "".join(
        checksum_charset[(c >> (5 * (7 - i))) & 31] for i in range(8)
    )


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
        try:
            return json.loads(self.cli(*args, wallet=wallet))
        except RecursionError:
            # Measured 2026-12-31: node output nested 16,000 deep
            # escaped as a raw RecursionError.
            raise RuntimeError(
                "node reply JSON nesting too deep") from None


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

    def mine():
        node.cli("generatetoaddress", 1, miner_addr, wallet="miner")

    def outputs_by_address(txid):
        tx = node.rpc("getrawtransaction", txid, True)
        return tx, {
            o["scriptPubKey"].get("address"): (o["n"], round(o["value"] * 1e8))
            for o in tx["vout"]
        }

    def wallet_utxo(wallet, min_sats):
        utxos = node.rpc("listunspent", 1, 9999999, wallet=wallet)
        candidates = [u for u in utxos if round(u["amount"] * 1e8) >= min_sats]
        if not candidates:
            raise SystemExit(f"no UTXO >= {min_sats} sats in wallet {wallet}")
        u = max(candidates, key=lambda x: x["amount"])
        return u["txid"], u["vout"], round(u["amount"] * 1e8)

    def relock(party, key_wallet, payout_outpoint, payout_sats,
               lock_sats, vault_address, fee_sats, extra_wallet=None):
        """Spend the CET payout output into the next vault lock.

        Returns (funding outpoint, change sats). Change goes to the
        party's ordinary wallet: for the HP that change is the
        withdrawal (roll 1) or nets against the top-up (roll 2,
        where the extra wallet input is the top-up source)."""
        inputs = [{"txid": payout_outpoint[0], "vout": payout_outpoint[1]}]
        total_in = payout_sats
        if extra_wallet:
            txid, vout, sats = wallet_utxo(extra_wallet, fee_sats + 1)
            inputs.append({"txid": txid, "vout": vout})
            total_in += sats
        change_sats = total_in - lock_sats - fee_sats
        change_addr = node.cli("getnewaddress", wallet=party)
        outputs = (
            f'[{{"{vault_address}": {lock_sats / 1e8:.8f}}}, '
            f'{{"{change_addr}": {change_sats / 1e8:.8f}}}]'
        )
        raw = node.cli("createrawtransaction", json.dumps(inputs), outputs)
        signed = node.rpc("signrawtransactionwithwallet", raw, wallet=key_wallet)
        if extra_wallet:
            signed = node.rpc(
                "signrawtransactionwithwallet", signed["hex"], wallet=extra_wallet
            )
        check(f"{party} relock fully signed", signed["complete"] is True)
        verdict = node.rpc("testmempoolaccept", json.dumps([signed["hex"]]))[0]
        check(f"{party} relock accepted", verdict["allowed"] is True,
              verdict.get("reject-reason", ""))
        txid = node.cli("sendrawtransaction", signed["hex"])
        mine()
        tx, outs = outputs_by_address(txid)
        check(f"{party} relock confirmed, locks exactly C",
              tx["confirmations"] >= 1
              and outs.get(vault_address) == (0, lock_sats),
              f"{txid}:0 {lock_sats} sats, change {change_sats}")
        spent = {(i["txid"], i["vout"]) for i in tx["vin"]}
        check(f"{party} relock spends its CET payout output",
              payout_outpoint in spent, str(sorted(spent)))
        return (txid, 0), change_sats

    try:
        # Terms for both legs from the Rust builder, checked against
        # the canonical numbers above before any coins move.
        leg_info = []
        for p0, p1, c_sats, grid_cents, user_sats, hp_sats in LEGS:
            info = cargo_example("address", "regtest", p0, p1)
            check(
                f"vault terms P0 ${p0 // 100:,} -> attested ${p1 // 100:,}",
                int(info["collateral_sats"]) == c_sats
                and int(info["cet_price_cents"]) == grid_cents
                and int(info["cet_user_sats"]) == user_sats
                and int(info["cet_hp_sats"]) == hp_sats,
                f"grid ${grid_cents / 100:,.2f}, user {user_sats}, hp {hp_sats}",
            )
            leg_info.append(info)
        vault_address = leg_info[0]["vault_address"]
        check("same keys -> same vault address every leg (Phase 1 shape)",
              leg_info[1]["vault_address"] == vault_address, vault_address)
        user_payout_addr = leg_info[0]["user_payout_address"]
        hp_payout_addr = leg_info[0]["hp_payout_address"]

        # Net-split reporting at the waterfall edges, no coins needed
        # (dummy outpoints; the builder only signs). The floor CET
        # omits the HP output and charges the fee to the user; a dust
        # HP remainder folds into the fee, so the effective fee
        # exceeds the request. Printed splits must be the built
        # transaction's outputs — re-doing hp_sats - fee beside it
        # panicked at the floor (0 - 212) after partial output.
        dummy = ["11" * 32, 0, "22" * 32, 0]
        floor = cargo_example("cet", 9_000_000, 4_500_000, *dummy,
                              CET_FEE_SATS)
        check("floor CET net split: HP omitted, fee from user",
              int(floor["cet_user_sats"]) == 22_222_222 - CET_FEE_SATS
              and int(floor["cet_hp_sats"]) == 0
              and int(floor["cet_fee_sats"]) == CET_FEE_SATS
              and int(floor["cet_vsize"]) == 169,
              f"user {floor['cet_user_sats']} hp {floor['cet_hp_sats']} "
              f"fee {floor['cet_fee_sats']}")
        dust = cargo_example("cet", 9_000_000, 4_545_000, *dummy, 219_800)
        check("dust HP remainder folds into the effective fee",
              int(dust["cet_user_sats"]) == 22_002_200
              and int(dust["cet_hp_sats"]) == 0
              and int(dust["cet_fee_sats"]) == 220_022,
              f"user {dust['cet_user_sats']} hp {dust['cet_hp_sats']} "
              f"fee {dust['cet_fee_sats']}")
        typo = subprocess.run(
            [CARGO, "run", "--quiet", "--example", "regtest_cet", "--",
             "cet", "9000000", "11700000", "11" * 32, "0", "22" * 32,
             "0", str(CET_FEE_SATS), "--wrong-outcom"],
            capture_output=True, text=True, cwd=PROTOTYPE)
        check("mistyped --wrong-outcome refuses, never builds the good CET",
              typo.returncode != 0 and "cet_hex=" not in typo.stdout,
              typo.stderr.strip().splitlines()[-1] if typo.stderr else "")

        # Smaller-notional, current-clock terms: one faucet drip
        # per side cannot lock the canonical 11,111,111 sats, and
        # terms created at the rehearsal clock (1_700_000_000) fund
        # years after their 24 h proposal window, which the ledger
        # refuses as stale-P0. The builder must size/clock the vault
        # the operator actually proposes: $8 mint at $90,000 locks
        # 8,888 sats/side, and its vault_id is the ledger's.
        small = cargo_example("address", "signet", 9_000_000, 9_900_000,
                              "--mint-cents", 800,
                              "--created-at", 1796000000)
        check("smaller-notional terms size to the faucet drip",
              int(small["collateral_sats"]) == 8_888
              and int(small["mint_cents"]) == 800
              and int(small["created_at"]) == 1796000000
              and small["vault_id"] ==
              "123a7c8122c237f7b7873699fb5ba8bd04f5c3dc344544020f787aca1eec1229"
              and int(small["cet_user_sats"]) + int(small["cet_hp_sats"])
              == 2 * 8_888,
              f"C {small['collateral_sats']} sats/side, "
              f"vault {small['vault_id'][:12]}...")
        # One spelling per argument, as in the Python CLIs: Rust
        # parse::<u64>() accepts +9000000 / 09000000 and Txid
        # accepts uppercase hex, so a transcript could name one
        # price/outpoint and build for another spelling of it; a
        # repeated sizing option must not last-win either.
        for label, argv in (
            ("signed price spelling refuses",
             ["address", "signet", "+9000000", "9900000"]),
            ("uppercase txid spelling refuses",
             ["cet", "9000000", "9900000", "AA" * 32, "0",
              "22" * 32, "0", str(CET_FEE_SATS)]),
            ("repeated --mint-cents refuses, never last-wins",
             ["address", "signet", "9000000", "9900000",
              "--mint-cents", "800", "--mint-cents", "900"]),
        ):
            refused = subprocess.run(
                [CARGO, "run", "--quiet", "--example", "regtest_cet",
                 "--", *argv],
                capture_output=True, text=True, cwd=PROTOTYPE)
            check(label,
                  refused.returncode != 0
                  and "vault_address=" not in refused.stdout
                  and "cet_hex=" not in refused.stdout,
                  refused.stderr.strip().splitlines()[-1]
                  if refused.stderr else "")

        # External-oracle CET (the WP5 Signet shape): the builder
        # must build under an announcement/attestation it did not
        # create -- attest.py owns the real oracle key -- and
        # refuse an attestation for another step, a partial option
        # set, or the test-oracle negative control combined with
        # an external attestation. Oracle secret 7 / nonce 8 are
        # rehearsal-only, distinct from the builder's secret 3.
        sys.path.insert(0, os.path.join(PROTOTYPE, "satd-oracle"))
        import oracle as oracle_mod
        canon = cargo_example("address", "signet", 9_000_000, 9_900_000)
        outcome = oracle_mod.attest_outcome(
            oracle_secret=(7).to_bytes(32, "big"),
            nonce_secret=(8).to_bytes(32, "big"),
            vault_id_bytes=bytes.fromhex(canon["vault_id"]),
            price_cents=9_900_000, p0_cents=9_000_000)
        ext_args = ["cet", "9000000", "9900000", "11" * 32, "0",
                    "22" * 32, "0", str(CET_FEE_SATS),
                    "--oracle-xonly", outcome["oracle_pubkey"],
                    "--oracle-nonce-xonly", outcome["nonce_point"],
                    "--attestation", outcome["signature"]]
        ext = cargo_example(*ext_args)
        check("external-oracle CET builds under the announced nonce",
              ext["oracle_xonly"] == outcome["oracle_pubkey"]
              and ext["oracle_nonce_xonly"] == outcome["nonce_point"]
              and ext["attestation"] == outcome["signature"]
              and int(ext["cet_user_sats"]) == 10_101_010
              and int(ext["cet_hp_sats"]) == 12_121_212 - CET_FEE_SATS,
              f"step {ext['cet_step']}, user {ext['cet_user_sats']}, "
              f"hp {ext['cet_hp_sats']}")
        neighbour = oracle_mod.attest_outcome(
            oracle_secret=(7).to_bytes(32, "big"),
            nonce_secret=(8).to_bytes(32, "big"),
            vault_id_bytes=bytes.fromhex(canon["vault_id"]),
            price_cents=9_945_000, p0_cents=9_000_000)
        for label, argv in (
            ("neighbouring-step external attestation refuses",
             ext_args[:-1] + [neighbour["signature"]]),
            ("partial external-oracle options refuse",
             ext_args[:-2]),
            ("--wrong-outcome with external attestation refuses",
             ext_args + ["--wrong-outcome"]),
        ):
            refused = subprocess.run(
                [CARGO, "run", "--quiet", "--example", "regtest_cet",
                 "--", *argv],
                capture_output=True, text=True, cwd=PROTOTYPE)
            check(label,
                  refused.returncode != 0
                  and "cet_hex=" not in refused.stdout,
                  refused.stderr.strip().splitlines()[-1]
                  if refused.stderr else "")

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
        # Key wallets holding only the payout keys (secrets 1/2 as
        # tr() descriptors), so CET payout outputs can be re-locked.
        for wallet, secret_byte in (("userkey", 1), ("hpkey", 2)):
            node.cli("createwallet", wallet, False, True, "", False, True)
            bare = f"tr({wif(secret_byte)})"
            desc = f"{bare}#{descriptor_checksum(bare)}"
            result = node.rpc(
                "importdescriptors",
                json.dumps([{"desc": desc, "timestamp": 0, "active": False}]),
                wallet=wallet,
            )
            check(f"{wallet} payout descriptor imported",
                  result[0]["success"] is True, str(result))
        miner_addr = node.cli("getnewaddress", wallet="miner")
        node.cli("generatetoaddress", 101, miner_addr, wallet="miner")
        for party in ("user", "hp"):
            party_addr = node.cli("getnewaddress", wallet=party)
            node.cli("sendtoaddress", party_addr, "0.2", wallet="miner")
        mine()

        funding = {}
        cet_payout_outpoints = {}
        hp_withdraw_sats = hp_topup_sats = None
        for leg, (p0, p1, c_sats, grid_cents, user_sats, hp_sats) in enumerate(LEGS):
            if leg == 0:
                # Each side locks exactly C in its own transaction
                # (spec section 3 two-transaction shape).
                for party in ("user", "hp"):
                    txid = node.cli(
                        "sendtoaddress", vault_address,
                        f"{c_sats / 1e8:.8f}", wallet=party,
                    )
                    _tx, outs = outputs_by_address(txid)
                    vout, sats = outs[vault_address]
                    check(f"{party} funding locks exactly C",
                          sats == c_sats, f"{txid}:{vout} {sats} sats")
                    funding[party] = (txid, vout)
                mine()
                for party, (txid, _v) in funding.items():
                    confs = node.rpc("getrawtransaction", txid, True)["confirmations"]
                    check(f"{party} funding confirmed", confs >= 1, f"{confs} conf")
            # Later legs arrive here with `funding` already set by
            # the relock step at the end of the previous leg.

            cet_args = [p0, p1, funding["user"][0], funding["user"][1],
                        funding["hp"][0], funding["hp"][1], CET_FEE_SATS]
            if leg == 0:
                bad = cargo_example("cet", *[str(a) for a in cet_args],
                                    "--wrong-outcome")
                verdict = node.rpc("testmempoolaccept",
                                   json.dumps([bad["cet_hex"]]))[0]
                check("wrong-outcome CET rejected by consensus validation",
                      verdict["allowed"] is False,
                      verdict.get("reject-reason", ""))
            good = cargo_example("cet", *[str(a) for a in cet_args])
            check(f"leg {leg + 1} CET outputs match the grid split",
                  int(good["cet_user_sats"]) == user_sats
                  and int(good["cet_hp_sats"]) == hp_sats - CET_FEE_SATS
                  and int(good["cet_price_cents"]) == grid_cents,
                  f"user {good['cet_user_sats']} hp {good['cet_hp_sats']} "
                  f"vsize {good['cet_vsize']}")
            verdict = node.rpc("testmempoolaccept",
                               json.dumps([good["cet_hex"]]))[0]
            check(f"leg {leg + 1} adapted CET accepted",
                  verdict["allowed"] is True)
            cet_txid = node.cli("sendrawtransaction", good["cet_hex"])
            check(f"leg {leg + 1} CET txid matches builder",
                  cet_txid == good["cet_txid"], cet_txid)
            mine()
            cet, outs = outputs_by_address(cet_txid)
            check(f"leg {leg + 1} CET confirmed, on-chain split exact",
                  cet["confirmations"] >= 1
                  and outs.get(user_payout_addr, (None, None))[1] == user_sats
                  and outs.get(hp_payout_addr, (None, None))[1]
                  == hp_sats - CET_FEE_SATS,
                  f"outputs {sorted(outs.values())}")
            spent = {(i["txid"], i["vout"]) for i in cet["vin"]}
            check(f"leg {leg + 1} CET spends both funding UTXOs",
                  spent == {funding["user"], funding["hp"]},
                  str(sorted(spent)))
            cet_payout_outpoints = {
                "user": (cet_txid, outs[user_payout_addr][0]),
                "hp": (cet_txid, outs[hp_payout_addr][0]),
            }

            # Roll into the next vault, funded from the settlement
            # outputs. User payout ~= new lock, so the user adds a
            # wallet UTXO for the fee on leg 1; the HP withdraws
            # change on leg 1 and tops up from its wallet on leg 2.
            next_c = LEGS[leg + 1][2] if leg + 1 < len(LEGS) else C3_SATS
            user_extra = "user" if user_sats < next_c + RELOCK_FEE_SATS else None
            funding_user, _user_change = relock(
                "user", "userkey", cet_payout_outpoints["user"], user_sats,
                next_c, vault_address,
                RELOCK_FEE_2IN_SATS if user_extra else RELOCK_FEE_SATS,
                extra_wallet=user_extra,
            )
            hp_payout_net = hp_sats - CET_FEE_SATS
            hp_extra = "hp" if hp_payout_net < next_c + RELOCK_FEE_SATS else None
            funding_hp, hp_change = relock(
                "hp", "hpkey", cet_payout_outpoints["hp"], hp_payout_net,
                next_c, vault_address,
                RELOCK_FEE_2IN_SATS if hp_extra else RELOCK_FEE_SATS,
                extra_wallet=hp_extra,
            )
            funding = {"user": funding_user, "hp": funding_hp}
            if leg == 0:
                hp_withdraw_sats = hp_change
            else:
                # Top-up = wallet sats consumed net of change.
                hp_topup_sats = next_c + RELOCK_FEE_2IN_SATS - hp_payout_net
                check("HP top-up covers the leg-2 shortfall plus fee",
                      hp_change > 0 and hp_topup_sats > 0,
                      f"top-up {hp_topup_sats} sats")

        # Chain accounting: exact-price reference vs on-chain sats.
        _legs, totals = roll_chain(10000, 90000, [117000, 81000])
        exact_user_leg2 = (2 * MINT_CENTS * 10**8 + 8_100_000) // (2 * 8_100_000)
        quantization_usd = (LEGS[1][4] - exact_user_leg2) * 81000 / 1e8
        hp_fees_usd = (
            (CET_FEE_SATS + RELOCK_FEE_SATS) * 117000
            + (CET_FEE_SATS + RELOCK_FEE_2IN_SATS) * 81000
        ) / 1e8
        hp_net_usd = (
            hp_withdraw_sats * 117000 / 1e8
            + C3_SATS * 81000 / 1e8
            - 10000
            - hp_topup_sats * 81000 / 1e8
        )
        expected_usd = totals["hp_net_pnl_usd"] - quantization_usd - hp_fees_usd
        check(
            "HP chain P&L decomposes: simulate exact-price figure "
            "minus CET quantization minus HP-borne fees",
            abs(hp_net_usd - expected_usd) < 0.05,
            f"on-chain ${hp_net_usd:,.2f} = simulate "
            f"${totals['hp_net_pnl_usd']:,.2f} - quantization "
            f"${quantization_usd:,.2f} - fees ${hp_fees_usd:,.2f} "
            f"(residual ${hp_net_usd - expected_usd:+.4f})",
        )
        check(
            "user leg-2 payout is $10,000 plus the quantization excess",
            abs(LEGS[1][4] * 81000 / 1e8 - 10000 - quantization_usd) < 0.01,
            f"${LEGS[1][4] * 81000 / 1e8:,.2f} at $81,000",
        )

        # Refund leg: vault 3's funding UTXOs are live and no
        # attestation ever arrives. The co-signed refund must be
        # non-final until its locktime, then confirm returning
        # C3 minus each side's fee share.
        height_now = node.rpc("getblockchaininfo")["blocks"]
        locktime = height_now + 5
        # Rehearsal clock: the example's terms are created at
        # 1_700_000_000, so the spec section 4.3 refund unlock
        # (maturity + 7 days) is 1_209_600 s later. Five regtest
        # blocks stand in for that wait; `now` is set five target
        # intervals before the unlock so the locktime validates
        # as maturity + 7 days, exactly as on Signet.
        refund_now = 1_700_000_000 + 1_209_600 - 5 * 600
        refund = cargo_example(
            "refund", 8_100_000,
            funding["user"][0], funding["user"][1],
            funding["hp"][0], funding["hp"][1],
            locktime, REFUND_FEE_PER_SIDE_SATS,
            height_now, refund_now,
        )
        refund_each = C3_SATS - REFUND_FEE_PER_SIDE_SATS
        check("refund outputs are C3 minus the per-side fee share",
              int(refund["refund_user_sats"]) == refund_each
              and int(refund["refund_hp_sats"]) == refund_each
              and int(refund["refund_locktime"]) == locktime,
              f"each {refund_each} sats, locktime {locktime}, "
              f"vsize {refund['refund_vsize']}")
        verdict = node.rpc("testmempoolaccept",
                           json.dumps([refund["refund_hex"]]))[0]
        check("refund before locktime is non-final",
              verdict["allowed"] is False
              and "non-final" in verdict.get("reject-reason", ""),
              verdict.get("reject-reason", ""))
        while node.rpc("getblockchaininfo")["blocks"] < locktime:
            mine()
        verdict = node.rpc("testmempoolaccept",
                           json.dumps([refund["refund_hex"]]))[0]
        check("refund at locktime is final and accepted",
              verdict["allowed"] is True,
              verdict.get("reject-reason", ""))
        refund_txid = node.cli("sendrawtransaction", refund["refund_hex"])
        check("refund txid matches builder",
              refund_txid == refund["refund_txid"], refund_txid)
        mine()
        rtx, outs = outputs_by_address(refund_txid)
        check("refund confirmed, both collaterals returned",
              rtx["confirmations"] >= 1
              and outs.get(user_payout_addr, (None, None))[1] == refund_each
              and outs.get(hp_payout_addr, (None, None))[1] == refund_each,
              f"outputs {sorted(outs.values())}")
        spent = {(i["txid"], i["vout"]) for i in rtx["vin"]}
        check("refund spends both vault-3 funding UTXOs",
              spent == {funding["user"], funding["hp"]},
              str(sorted(spent)))

        # Partial-funding leg: a fresh vault at $81,000 where only
        # the user locks C3 and the HP never funds. No joint refund
        # or CET can confirm (their second input does not exist);
        # the partial refund co-signed at setup is the only exit.
        # (Top the user wallet up first: its earlier coins are
        # locked in the chain above or sit in the payout-key wallet.)
        user_addr = node.cli("getnewaddress", wallet="user")
        node.cli("sendtoaddress", user_addr, "0.13", wallet="miner")
        mine()
        lone_txid = node.cli(
            "sendtoaddress", vault_address, f"{C3_SATS / 1e8:.8f}",
            wallet="user",
        )
        _tx, outs = outputs_by_address(lone_txid)
        lone_vout, lone_sats = outs[vault_address]
        check("lone user funding locks exactly C3, HP never funds",
              lone_sats == C3_SATS, f"{lone_txid}:{lone_vout} {lone_sats} sats")
        mine()
        partial_height_now = node.rpc("getblockchaininfo")["blocks"]
        partial_locktime = partial_height_now + 5
        partial = cargo_example(
            "partial-refund", 8_100_000, "user",
            lone_txid, lone_vout, partial_locktime,
            PARTIAL_REFUND_FEE_SATS,
            partial_height_now, refund_now,
        )
        check("partial refund returns C3 minus its fee",
              int(partial["partial_refund_sats"])
              == C3_SATS - PARTIAL_REFUND_FEE_SATS
              and int(partial["partial_refund_locktime"]) == partial_locktime,
              f"{partial['partial_refund_sats']} sats, "
              f"locktime {partial_locktime}, "
              f"vsize {partial['partial_refund_vsize']}")
        verdict = node.rpc("testmempoolaccept",
                           json.dumps([partial["partial_refund_hex"]]))[0]
        check("partial refund before locktime is non-final",
              verdict["allowed"] is False
              and "non-final" in verdict.get("reject-reason", ""),
              verdict.get("reject-reason", ""))
        while node.rpc("getblockchaininfo")["blocks"] < partial_locktime:
            mine()
        verdict = node.rpc("testmempoolaccept",
                           json.dumps([partial["partial_refund_hex"]]))[0]
        check("partial refund at locktime is final and accepted",
              verdict["allowed"] is True,
              verdict.get("reject-reason", ""))
        partial_txid = node.cli(
            "sendrawtransaction", partial["partial_refund_hex"])
        check("partial refund txid matches builder",
              partial_txid == partial["partial_refund_txid"], partial_txid)
        mine()
        ptx, outs = outputs_by_address(partial_txid)
        check("partial refund confirmed, lone collateral returned",
              ptx["confirmations"] >= 1
              and outs.get(user_payout_addr, (None, None))[1]
              == C3_SATS - PARTIAL_REFUND_FEE_SATS,
              f"outputs {sorted(outs.values())}")
        spent = {(i["txid"], i["vout"]) for i in ptx["vin"]}
        check("partial refund spends only the lone funding UTXO",
              spent == {(lone_txid, lone_vout)}, str(sorted(spent)))

        height = node.rpc("getblockchaininfo")["blocks"]
        print(f"\nRegtest roll-chain + refund rehearsal complete at height {height}: "
              f"{sum(ok for _, ok in checks)}/{len(checks)} checks passed.")
        print(f"HP withdrew {hp_withdraw_sats} sats at $117,000, topped up "
              f"{hp_topup_sats} sats at $81,000, net P&L ${hp_net_usd:,.2f} "
              f"(simulate.py exact-price: ${totals['hp_net_pnl_usd']:,.2f}).")
        print("This is a regtest rehearsal only — WP5 on Signet has "
              "its coins and WP1 payment confirmed; vault leg next.")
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

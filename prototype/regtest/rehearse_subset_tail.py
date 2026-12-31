#!/usr/bin/env python3
"""Regtest proof: a non-designated subset and both tails (gap item 2).

The named remainder in ``prototype/coverage/DECISION.md`` item 3: "a
regtest rehearsal settling a CET from a non-designated subset (two
operators offline) and a tail outcome under that subset."  The earlier
guarded rehearsals settle under one oracle key (the Rust examples);
this one runs the decided shape end to end and lets Bitcoin Core
judge every transaction:

* the normal 5-of-7 oracle tier is a real FROST group
  (``prototype/frost/frost.py``); the settling subset is
  (2, 4, 5, 6, 7) -- operators 1 and 3 offline, never the
  designated first five (1, 2, 3, 4, 5) the v2 path announces;
* the outcome message is ``combined_coverage.outcome_message_v3``
  (tier and subset mask inside the signed bytes), the adaptor point
  is derived from that subset's pre-announced nonce commitments
  before funding, and the attestation is that subset's aggregated
  FROST signature, produced only after the funding confirms;
* CET bytes are the buffered form re-derived by
  ``buffered_coverage.expected_cets`` (locked byte for byte to the
  Rust vector in the coverage tests), the leaf and vault script come
  from ``guard/taproot_scripts.py`` (also Rust-vector locked), the
  sighash and every guard adaptor signature are checked by
  ``coverage/guard_crypto.py`` before anything is broadcast, and the
  parties plain-sign the same sighash.  Order is the protocol's:
  announcement, funding transaction built and signed but NOT
  broadcast, guard and party signatures over its outpoint, then
  broadcast, confirmation, attestation, settlement;
* three vaults settle under that one subset: a grid outcome
  (index 151, 1.25x), tail-low (index 0, a 0.40x price, holder
  takes collateral and buffer) and tail-high (index 602, a 9.0x
  price clamped to the 8.0x split).  Core must also refuse four
  guards, a guard signature from outside the setup guard set in a
  setup guard's slot, the designated subset's attestation scalar
  applied to the non-designated point, each tail's witness on
  another outcome's split, and a one-satoshi tamper.

One accepted control is stated, not hidden: the leaf is any five of
seven guards, so guard 6 -- outside the fixed five-guard setup set --
plain-signing the honest CET live is accepted by Core.  The bundle
discipline (exactly five pre-signed guard signatures per point,
DECISION.md) is an off-chain setup rule; Bitcoin enforces the leaf,
and a live five-guard coalition was already the known boundary.

Honest limits: the oracle group here is the trusted-dealer setup of
``frost.py`` with deterministic test coefficients and nonce pairs,
in one process -- this proves the subset mathematics, the v3
message, the adaptor lock and Core's verdict, not the distributed
DKG, the announcement transport, announcement provenance, or the
Rust bundle producer, which stay open in DECISION.md.  Only the
three settled entries are signed, not a whole 21 x 603 bundle (the
whole-bundle gate is ``guard_crypto.py`` and its measurement).  The
fund script is a test key; reserve custody stays open.  The guard
adaptor signer below mirrors the test signer in
``coverage/tests/test_guard_crypto.py`` (musig2 ``sign_solo_adaptor``
shape); the evidence is not the signer but the Rust-vector-locked
verifier plus Core accepting the adapted signatures.

Regtest only; deterministic test keys; no real money, no mainnet.

    python3 prototype/regtest/rehearse_subset_tail.py
"""
import hashlib, json, os, shutil, socket, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
for _p in (HERE.parent / "coverage", HERE.parent / "frost",
           HERE.parent / "guard", HERE.parent / "satd-oracle"):
    sys.path.insert(0, str(_p))

import bip340  # noqa: E402
import buffered_coverage as bc  # noqa: E402
import combined_coverage as cc  # noqa: E402
import frost  # noqa: E402
import guard_crypto as gc  # noqa: E402
import outcome_v2 as ec  # noqa: E402  (group nonce, adaptor point, EC)
import taproot_scripts as ts  # noqa: E402

BITCOIND = shutil.which("bitcoind") or os.path.expanduser("~/.local/bin/bitcoind")
CLI = shutil.which("bitcoin-cli") or os.path.expanduser("~/.local/bin/bitcoin-cli")
N, P, G = bip340._N, bip340._P, bip340._G
DESIGNATED = (1, 2, 3, 4, 5)
SUBSET = (2, 4, 5, 6, 7)          # operators 1 and 3 offline
SETUP_GUARDS = (1, 2, 3, 4, 5)    # DECISION.md: one fixed setup guard set
FEE = 1_000
TERMS = bc.BufferedTerms(9_000_000, 1_000_000, 6_393)  # P0 $90,000, $10,000
FALLBACK = 1_700_000_000 + 187 * 86_400
CHECKS, FAIL, CORE = [], [], {"accepted": 0, "rejected": 0}

def check(name, ok, detail=""):
    CHECKS.append(name)
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)
    if not ok: FAIL.append(name)

def H(*parts):
    h = hashlib.sha256()
    for p in parts: h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.digest()

def scalar(*parts):
    return int.from_bytes(H(*parts), "big") % (N - 1) + 1

def compressed(point):
    return (b"\x02" if point[1] % 2 == 0 else b"\x03") + point[0].to_bytes(32, "big")

# ------------------------------------------------------------- test keys
GUARD_SECRETS = {i: scalar("subset-tail guard", i) for i in range(1, 8)}
GUARD_KEYS = tuple(ec._jac_mul(GUARD_SECRETS[i], G)[0].to_bytes(32, "big")
                   for i in range(1, 8))
USER_SECRET = scalar("subset-tail user").to_bytes(32, "big")
HP_SECRET = scalar("subset-tail hp").to_bytes(32, "big")
USER, HP = bip340.compressed_pubkey(USER_SECRET), bip340.compressed_pubkey(HP_SECRET)
LEAF = ts.guarded_leaf(GUARD_KEYS, USER, HP)
VAULT_SCRIPT = ts.vault_script(GUARD_KEYS, USER, HP)
SCRIPTS = bc.SettlementScripts(
    ts.escrow_script(GUARD_KEYS, USER, FALLBACK),
    ts.escrow_script(GUARD_KEYS, HP, FALLBACK),       # HP-leg escrow
    ts.hp_payout_script(HP),
    ts.p2tr_script(bip340.pubkey_from_secret(
        scalar("subset-tail fund test key").to_bytes(32, "big"))))

def control_block():
    """Single-leaf BIP 341 control block; parity re-derived, x checked."""
    internal = ts.nums_internal_key()
    compact = b"\xfd" + len(LEAF).to_bytes(2, "little") \
        if len(LEAF) >= 0xFD else bytes([len(LEAF)])
    leaf_hash = bip340._tagged_hash("TapLeaf", b"\xc0" + compact + LEAF)
    tweak = int.from_bytes(bip340._tagged_hash(
        "TapTweak", internal + leaf_hash), "big")
    output = bip340._point_add(
        bip340._lift_x(int.from_bytes(internal, "big")),
        bip340._point_mul(tweak))
    assert VAULT_SCRIPT == ts.p2tr_script(output[0].to_bytes(32, "big"))
    return bytes([0xC0 | (output[1] & 1)]) + internal

CONTROL = control_block()

def sign_adaptor(secret_int, sighash, point_bytes, seed=b""):
    """Test-only musig2 solo adaptor signer (see module docstring)."""
    pub = ec._jac_mul(secret_int, G)
    d = secret_int if pub[1] % 2 == 0 else N - secret_int
    k = int.from_bytes(H(b"subset-tail nonce", secret_int.to_bytes(32, "big"),
                         sighash, point_bytes, seed), "big") % N or 1
    nonce = ec._jac_mul(k, G)
    t = gc._decode_compressed(point_bytes, "point")
    adapted = ec._jac_to_affine(ec._jac_add_affine(ec._jac_from_affine(nonce), t))
    if adapted[1] % 2: k = N - k
    e = int.from_bytes(bip340._tagged_hash(
        "BIP0340/challenge",
        adapted[0].to_bytes(32, "big") + pub[0].to_bytes(32, "big") + sighash),
        "big") % N
    return compressed(nonce) + ((k + e * d) % N).to_bytes(32, "big")

def witness_tx(raw, guard_sigs, user_sig, hp_sig):
    """One-input segwit form; stack [HP, U, G7..G1, leaf, control].

    Parsed first with the strict frozen-form reader (TX_FORMAT.md,
    2026-12-18y), never spliced by offset: the old splice trusted
    ``raw[:4]``/``raw[-4:]``, so a two-input transaction came back
    with one stack for two inputs, trailing or bent bytes were
    witnessed as if honest, an already-witnessed transaction got a
    second marker, and a witness item past 65,535 bytes crashed its
    two-byte varint lambda.  These scripts build their own known
    shape, so a shape that is not that shape is a rehearsal bug and
    refuses by name here instead of as an unexplained Core refusal.
    Honest bytes are byte-identical to the old splice."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("transaction bytes must be bytes")
    raw = bytes(raw)
    version, inputs, _outputs, _locktime = gc._parse_tx(raw)
    if int.from_bytes(version, "little", signed=True) != 2:
        raise ValueError("rehearsal spends are version 2, signed int32")
    if len(inputs) != 1:
        raise ValueError(f"{len(inputs)} inputs: this stack witnesses "
                         "exactly the one vault input")
    if inputs[0][1]:
        raise ValueError("scriptSig must be empty: the vault signs in "
                         "the witness")
    stack = [hp_sig, user_sig] \
        + [guard_sigs.get(i, b"") for i in range(7, 0, -1)] \
        + [LEAF, CONTROL]
    if any(not isinstance(x, (bytes, bytearray)) for x in stack):
        raise ValueError("witness items must be bytes")
    witness = gc._compact(len(stack)) + b"".join(
        gc._compact(len(x)) + bytes(x) for x in stack)
    return raw[:4] + b"\x00\x01" + raw[4:-4] + witness + raw[-4:]

# ------------------------------------------------------------- FROST tier
SETUP = frost.dealer_setup(5, 7, coefficients=[
    scalar("subset-tail normal tier", j) for j in range(5)])
SET_ID = H("subset-tail oracle set", SETUP.group_pubkey)

class Session:
    """One (vault, subset, outcome) announcement, attested later."""

    def __init__(self, vault_id, subset, outcome):
        self.subset, self.outcome = subset, outcome
        self.message = cc.outcome_message_v3(
            vault_id=vault_id, set_id=SET_ID, subset=subset, outcome=outcome)
        self.signers = [SETUP.signer(i, nonce_pair=(
            scalar("nonce hiding", vault_id, subset, outcome.index, i),
            scalar("nonce binding", vault_id, subset, outcome.index, i)))
            for i in subset]
        self.commitments = frost._canonical_commitments(
            SETUP.public, [s.commitment() for s in self.signers])
        self.group_nonce_x = ec._group_nonce_x(
            SETUP.public, self.message, self.commitments)
        self.point = ec.adaptor_point_v2(
            SETUP.group_pubkey, self.group_nonce_x, self.message)

    def attest(self):
        partials = [s.sign(self.message, self.commitments) for s in self.signers]
        sig = frost.aggregate(SETUP.public, self.message,
                              self.commitments, partials)
        assert sig[:32] == self.group_nonce_x
        assert bip340.schnorr_verify(SETUP.group_pubkey, self.message, sig)
        # The released scalar really is the announced point's scalar.
        assert compressed(ec._jac_mul(
            int.from_bytes(sig[32:], "big"), G)) == self.point
        return sig[32:]

def main():
    started = time.time()
    check("settling subset is committed, non-designated, 1 and 3 offline",
          SUBSET in cc.signer_subsets() and SUBSET != DESIGNATED
          and not set(SUBSET) & {1, 3}, f"{SUBSET} of 21 subsets")
    prices = [(11_250_000, 151), (3_600_000, 0), (81_000_000, 602)]
    check("1.25x / 0.40x / 9.0x map to grid 151 / tail-low / tail-high",
          all(cc.outcome_for_price(TERMS.p0_cents, p).index == i
              for p, i in prices))

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    datadir = tempfile.mkdtemp(prefix="satd-subset-tail-")
    proc = subprocess.Popen([BITCOIND, "-regtest", f"-datadir={datadir}",
                             "-listen=0", "-fallbackfee=0.0001", "-txindex",
                             f"-rpcport={port}"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def rpc(*args, wallet=None):
        cmd = [CLI, "-regtest", f"-datadir={datadir}", f"-rpcport={port}"]
        if wallet: cmd.append(f"-rpcwallet={wallet}")
        out = subprocess.run(cmd + [str(a) for a in args],
                             capture_output=True, text=True, timeout=180)
        if out.returncode: raise RuntimeError(out.stderr.strip())
        s = out.stdout.strip()
        try: return json.loads(s)
        except (json.JSONDecodeError, RecursionError): return s  # RecursionError: measured 2026-12-31, a reply nested 16,000 deep escaped as a crash instead of this raw-string fallback

    def judge(name, raw_witness, want_allowed):
        v = rpc("testmempoolaccept", json.dumps([raw_witness.hex()]))[0]
        CORE["accepted" if v["allowed"] else "rejected"] += 1
        check(name, v["allowed"] == want_allowed,
              f"vsize {v.get('vsize', '-')}" if v["allowed"]
              else v.get("reject-reason", ""))
        return v

    try:
        for _ in range(300):
            try: rpc("getblockcount"); break
            except Exception: time.sleep(0.2)
        print(f"Core {rpc('getnetworkinfo')['subversion']} regtest, "
              f"port {port}", flush=True)
        rpc("createwallet", "w")
        mine = rpc("getnewaddress", wallet="w")
        rpc("generatetoaddress", 101, mine)
        vault_addr = rpc("decodescript", VAULT_SCRIPT.hex())["address"]
        total = TERMS.total_sats

        def build_vault(label, outcome):
            """Announce, build funding unbroadcast, pre-sign, broadcast."""
            vault_id = H("subset-tail vault", label)
            session = Session(vault_id, SUBSET, outcome)
            raw = rpc("createrawtransaction", "[]",
                      f'{{"{vault_addr}": {total / 1e8:.8f}}}')
            funded = rpc("fundrawtransaction", raw, wallet="w")["hex"]
            signed = rpc("signrawtransactionwithwallet", funded, wallet="w")
            assert signed["complete"]
            decoded = rpc("decoderawtransaction", signed["hex"])
            vout = next(o["n"] for o in decoded["vout"]
                        if o["scriptPubKey"].get("address") == vault_addr
                        and round(o["value"] * 1e8) == total)
            cets = bc.expected_cets(TERMS, SCRIPTS, FEE, decoded["txid"], vout)
            cet = cets[outcome.index]
            sighash = gc.tapscript_sighash(
                cet.raw, [(total, VAULT_SCRIPT)], 0, LEAF)
            adaptor_sigs = {g: sign_adaptor(GUARD_SECRETS[g], sighash,
                                            session.point)
                            for g in SETUP_GUARDS}
            for g, sig in adaptor_sigs.items():   # Rust-vector-locked gate
                gc.verify_guard_adaptor(GUARD_KEYS[g - 1], sig, sighash,
                                        session.point)
            parties = (bip340.schnorr_sign(USER_SECRET, sighash, b"\x00" * 32),
                       bip340.schnorr_sign(HP_SECRET, sighash, b"\x00" * 32))
            rpc("sendrawtransaction", signed["hex"])
            rpc("generatetoaddress", 1, mine)
            return dict(label=label, vault_id=vault_id, session=session,
                        txid=decoded["txid"], vout=vout, cets=cets, cet=cet,
                        sighash=sighash, adaptor_sigs=adaptor_sigs,
                        user_sig=parties[0], hp_sig=parties[1])

        def adapted(v, scalar_bytes):
            return {g: gc.adapt_guard_signature(s, scalar_bytes)
                    for g, s in v["adaptor_sigs"].items()}

        def settle(v, guard_sigs):
            tx = witness_tx(v["cet"].raw, guard_sigs, v["user_sig"], v["hp_sig"])
            txid = rpc("sendrawtransaction", tx.hex())
            rpc("generatetoaddress", 1, mine)
            confirmed = rpc("getrawtransaction", txid, "true")
            outs = [round(o["value"] * 1e8) for o in confirmed["vout"]]
            want = [value for value, _ in v["cet"].outputs]
            return txid, outs, want, confirmed.get("confirmations", 0)

        # -------------------------------------- grid, non-designated
        v = build_vault("grid", cc.outcomes()[151])
        check("grid: 5 guard adaptor signatures verified pre-funding",
              len(v["adaptor_sigs"]) == 5,
              f"outpoint {v['txid'][:12]}..:{v['vout']}, {total} sats")
        try:
            frost._canonical_commitments(SETUP.public,
                                         v["session"].commitments[:4])
            four_refused = False
        except frost.FrostError:
            four_refused = True
        check("four operators cannot even form the FROST session", four_refused)
        scalar_bytes = v["session"].attest()
        check("grid: subset (2,4,5,6,7) FROST attestation verifies, "
              "scalar is the announced point's", True)
        good = adapted(v, scalar_bytes)

        judge("Core rejects four guards (G5 empty)",
              witness_tx(v["cet"].raw,
                         {g: s for g, s in good.items() if g != 5},
                         v["user_sig"], v["hp_sig"]), False)
        outside = gc.adapt_guard_signature(
            sign_adaptor(GUARD_SECRETS[6], v["sighash"], v["session"].point),
            scalar_bytes)
        judge("Core rejects guard 6 (outside setup set) in guard 5's slot",
              witness_tx(v["cet"].raw, {**good, 5: outside},
                         v["user_sig"], v["hp_sig"]), False)
        designated = Session(v["vault_id"], DESIGNATED, cc.outcomes()[151])
        wrong_scalar = designated.attest()
        check("designated subset has a different point for the same outcome",
              designated.point != v["session"].point)
        judge("Core rejects designated subset's scalar on the "
              "non-designated point",
              witness_tx(v["cet"].raw, adapted(v, wrong_scalar),
                         v["user_sig"], v["hp_sig"]), False)
        tampered = [(value + (1 if i == 0 else -1 if i == 1 else 0), script)
                    for i, (value, script) in enumerate(v["cet"].outputs)]
        judge("Core rejects one satoshi moved holder-ward",
              witness_tx(bc._raw_tx(v["txid"], v["vout"], tuple(tampered)),
                         good, v["user_sig"], v["hp_sig"]), False)
        live6 = {g: s for g, s in good.items() if g != 5}
        live6[6] = bip340.schnorr_sign(
            GUARD_SECRETS[6].to_bytes(32, "big"), v["sighash"], b"\x00" * 32)
        judge("Core ACCEPTS live guard 6 replacing guard 5 (leaf is "
              "any 5-of-7; bundle rule is off-chain)",
              witness_tx(v["cet"].raw, live6, v["user_sig"], v["hp_sig"]), True)
        judge("Core accepts honest grid CET from subset (2,4,5,6,7)",
              witness_tx(v["cet"].raw, good, v["user_sig"], v["hp_sig"]), True)
        txid, outs, want, conf = settle(v, good)
        check("grid CET confirmed, outputs exact, conserves",
              outs == want and sum(outs) + FEE == total and conf >= 1,
              f"{outs} + {FEE} == {total}")

        # -------------------------------------- tail-low, same subset
        v = build_vault("tail-low", cc.outcomes()[0])
        check("buffered tail-low is not the floor grid transaction",
              v["cet"].raw != v["cets"][1].raw,
              f"tail {v['cet'].outputs[0][0]} vs floor "
              f"{v['cets'][1].outputs[0][0]} holder sats")
        good = adapted(v, v["session"].attest())
        judge("Core rejects tail-low witness on the floor split",
              witness_tx(v["cets"][1].raw, good,
                         v["user_sig"], v["hp_sig"]), False)
        judge("Core rejects tail-low witness on the 1.25x split",
              witness_tx(v["cets"][151].raw, good,
                         v["user_sig"], v["hp_sig"]), False)
        judge("Core rejects four guards on tail-low",
              witness_tx(v["cet"].raw,
                         {g: s for g, s in good.items() if g != 1},
                         v["user_sig"], v["hp_sig"]), False)
        tampered = [(value + (1 if i == 0 else 0), script)
                    for i, (value, script) in enumerate(v["cet"].outputs)]
        judge("Core rejects tail-low with one satoshi added",
              witness_tx(bc._raw_tx(v["txid"], v["vout"], tuple(tampered)),
                         good, v["user_sig"], v["hp_sig"]), False)
        judge("Core accepts 0.40x tail-low from subset (2,4,5,6,7)",
              witness_tx(v["cet"].raw, good, v["user_sig"], v["hp_sig"]), True)
        txid, outs, want, conf = settle(v, good)
        check("tail-low confirmed: holder takes collateral and buffer",
              outs == want == [total - FEE - bc.ANCHOR_SATS, bc.ANCHOR_SATS]
              and conf >= 1, f"{outs}")

        # -------------------------------------- tail-high, same subset
        v = build_vault("tail-high", cc.outcomes()[602])
        check("tail-high pays the 8.0x split (same bytes as grid 601, "
              "different outcome message)",
              v["cet"].raw == v["cets"][601].raw
              and cc.outcome_message_v3(
                  vault_id=v["vault_id"], set_id=SET_ID, subset=SUBSET,
                  outcome=cc.outcomes()[601]) != v["session"].message)
        good = adapted(v, v["session"].attest())
        judge("Core rejects tail-high witness on the 7.98x split",
              witness_tx(v["cets"][600].raw, good,
                         v["user_sig"], v["hp_sig"]), False)
        judge("Core rejects tail-high witness on the 1.25x split",
              witness_tx(v["cets"][151].raw, good,
                         v["user_sig"], v["hp_sig"]), False)
        tampered = [(value + (1 if i == 1 else -1 if i == 0 else 0), script)
                    for i, (value, script) in enumerate(v["cet"].outputs)]
        judge("Core rejects tail-high with one satoshi moved HP-ward",
              witness_tx(bc._raw_tx(v["txid"], v["vout"], tuple(tampered)),
                         good, v["user_sig"], v["hp_sig"]), False)
        judge("Core accepts 9.0x tail-high (8.0x clamp) from subset "
              "(2,4,5,6,7)",
              witness_tx(v["cet"].raw, good, v["user_sig"], v["hp_sig"]), True)
        txid, outs, want, conf = settle(v, good)
        check("tail-high confirmed, outputs exact, conserves",
              outs == want and sum(outs) + FEE == total and conf >= 1,
              f"{outs} + {FEE} == {total}")

        height = rpc("getblockcount")
        print(f"\n{len(CHECKS) - len(FAIL)}/{len(CHECKS)} checks, "
              f"Core accepted {CORE['accepted']}, rejected "
              f"{CORE['rejected']}, height {height}, "
              f"{time.time() - started:.1f} s wall")
        print("ALL PASS" if not FAIL else f"FAILURES: {FAIL}")
        return 1 if FAIL else 0
    finally:
        try: rpc("stop")
        except Exception: proc.terminate()
        proc.wait(timeout=60); shutil.rmtree(datadir, ignore_errors=True)

if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Regtest proof: the funding v2 builder, end to end (items 1/2/4).

The named residue in ``prototype/funding/README.md``: "no regtest
rehearsal of this builder has run (the guarded spends were proved in
regtest separately)."  This runs ``funding/funding_v2.py`` itself --
freeze, verify whole, publish, fund -- against real regtest coins,
and lets Bitcoin Core judge every transaction:

* two Core wallets (user, hedge provider) hold confirmed P2WPKH
  coins; the buffered terms ($10,000 at P0 $90,000, 6,393-sat buffer,
  vault 22,228,615 sats) pin seven guard keys and the real escrow /
  payout / fund scripts, and ``FundingPlan`` freezes the joint
  transaction over those exact outpoints (vault vout 0, one change
  per side, 240-sat anchor last, final sequences);
* Core refuses the frozen bytes as they are, and refuses them with
  only one party's witness.  That is a real seam, stated not hidden:
  the builder emits non-witness serialization and builds no witness,
  so ``FundingSession.fund``'s broadcaster receives unsigned bytes
  and input signing is an external wallet act.  Here the two Core
  wallets sign their own inputs inside the broadcaster; SegWit-only
  inputs are what make the txid the bundle was signed against survive
  signing, and Core's decoder confirms it unchanged;
* before any coin moves the session verifies the buffered bundle
  whole: 21 x 603 entries, 603 CET transactions byte for byte (602
  distinct), both parties' real BIP-340 signatures on every distinct
  CET (1,204) and on the terms hash, and the initial refund
  re-derived with all nine setup signatures.  Publication is a local
  injected receipt naming the verified digest, labelled as such;
* the funding transaction is broadcast, mined and read back exact;
  a one-satoshi tamper after signing is refused; the vault id stays
  claimed in the replay registry;
* the subsequent spend is the bundle's own initial refund, not a
  transaction invented for the rehearsal: Core refuses it as
  non-final before its slot-0 locktime (maturity + 14 days, reached
  by mocktime), refuses four guards after it, accepts guards 3-7 as
  well as the broadcast guards 1-5 (all nine signatures were
  collected at setup), and confirms the refund with the Rust peg
  waterfall exact to the satoshi; the vault UTXO is then gone and the
  same refund under another witness is refused as already known.

The exact seam this does NOT close: the 63,315 guard adaptor
signatures in the 12,663 entries are the labelled hash-tag doubles of
``funding/tests/test_funding_v2.py``, checked by an injected tag
verifier, because no producer announces 21 x 603 oracle points and
signs them yet (``guard_crypto.buffered_funding_verifier`` is the
real hook waiting for that producer; a session with no verifier at
all is shown refusing below).  So this proves the builder, the state
machine, the real party/refund gates, and Core accepting the funded
vault and its refund exit -- never that a vault whose guard adaptor
signatures nobody cryptographically checked is safe to fund.  No CET
settlement here (that needs an attestation scalar for a real adaptor
point; ``rehearse_subset_tail.py`` proves that shape separately), no
announcement transport or provenance, no CPFP of a stuck funding
transaction (the frozen fee here is ample; the anchor is only shown
created, not spent), no confirmation tracking beyond this script,
fund script a test key, all keys deterministic test keys in one
process.

Regtest only; no real money, no mainnet.

    python3 prototype/regtest/rehearse_funding_builder.py
"""
import hashlib, json, os, shutil, socket, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
for _p in (HERE.parent / "funding", HERE.parent / "coverage",
           HERE.parent / "guard", HERE.parent / "satd-oracle"):
    sys.path.insert(0, str(_p))

import bip340  # noqa: E402
import buffered_coverage as bc  # noqa: E402
import combined_coverage as cc  # noqa: E402
import funding_v2 as fv  # noqa: E402
import guard_crypto as gc  # noqa: E402
import outcome_v2 as ec  # noqa: E402  (Jacobian EC for the test signer)
import party_signatures as ps  # noqa: E402
import taproot_scripts as ts  # noqa: E402

BITCOIND = shutil.which("bitcoind") or os.path.expanduser("~/.local/bin/bitcoind")
CLI = shutil.which("bitcoin-cli") or os.path.expanduser("~/.local/bin/bitcoin-cli")
N, G = bip340._N, bip340._G
FUNDING_FEE, CET_FEE, BUFFER = 2_001, 1_000, 6_393
CHECKS, FAIL, CORE = [], [], {"accepted": 0, "rejected": 0}

def check(name, ok, detail=""):
    CHECKS.append(name)
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)
    if not ok: FAIL.append(name)

def H(*parts):
    h = hashlib.sha256()
    for p in parts: h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.digest()

def tag(*parts):  # labelled guard-adaptor double, as in funding tests
    return (H(*parts) + H(b"x", *parts) + H(b"y", *parts))[:65]

def txid_of(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()

# ------------------------------------------------------------- test keys
def secret(name):
    return int.from_bytes(H("funding-builder regtest", name), "big") % (N - 1) + 1

def pub(s):
    x, y = ec._jac_mul(s, G)
    return (b"\x02" if y % 2 == 0 else b"\x03") + x.to_bytes(32, "big")

def signer(s):
    """BIP-340 test signer (funding tests' Jacobian form); Core and the
    Rust-vector-locked verifiers are the evidence, not this signer."""
    point = ec._jac_mul(s, G)
    xonly, d = point[0].to_bytes(32, "big"), s if point[1] % 2 == 0 else N - s
    def sign(msg):
        t = int.from_bytes(bip340._tagged_hash("BIP0340/aux", bytes(32)), "big") ^ d
        k = int.from_bytes(bip340._tagged_hash(
            "BIP0340/nonce", t.to_bytes(32, "big") + xonly + msg), "big") % N
        r_point = ec._jac_mul(k, G)
        k = k if r_point[1] % 2 == 0 else N - k
        r = r_point[0].to_bytes(32, "big")
        e = int.from_bytes(bip340._tagged_hash(
            "BIP0340/challenge", r + xonly + msg), "big") % N
        return r + ((k + e * d) % N).to_bytes(32, "big")
    return sign

GUARD_SECRETS = tuple(secret(f"guard-{i}") for i in range(1, 8))
GUARD_XONLY = tuple(pub(s)[1:] for s in GUARD_SECRETS)
PARTY = {"user": secret("user"), "hp": secret("hp")}
USER, HP = pub(PARTY["user"]), pub(PARTY["hp"])
SIGN = {k: signer(v) for k, v in PARTY.items()}
GUARD_SIGN = tuple(signer(s) for s in GUARD_SECRETS)
LEAF = ts.guarded_leaf(GUARD_XONLY, USER, HP)
VAULT_SCRIPT = ts.vault_script(GUARD_XONLY, USER, HP)

def control_block():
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

def main():
    started = time.time()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    datadir = tempfile.mkdtemp(prefix="satd-funding-builder-")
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

    def judge(name, raw, want_allowed):
        raw_hex = raw.hex() if isinstance(raw, (bytes, bytearray)) else raw
        v = rpc("testmempoolaccept", json.dumps([raw_hex]))[0]
        CORE["accepted" if v["allowed"] else "rejected"] += 1
        check(name, v["allowed"] == want_allowed,
              f"vsize {v.get('vsize', '-')}, fee {v.get('fees', {}).get('base', '-')}"
              if v["allowed"] else v.get("reject-reason", ""))
        return v

    try:
        for _ in range(300):
            try: rpc("getblockcount"); break
            except Exception: time.sleep(0.2)
        print(f"Core {rpc('getnetworkinfo')['subversion']} regtest, "
              f"port {port}", flush=True)
        for w in ("miner", "user", "hp"):
            rpc("createwallet", w)
        mine = rpc("getnewaddress", wallet="miner")
        rpc("generatetoaddress", 101, mine)
        created = rpc("getblockheader", rpc("getbestblockhash"))["time"]

        # ------------------------------------------ terms, real coins
        fallback = created + fv.MATURITY_SECONDS + 180 * 86_400
        scripts = bc.SettlementScripts(
            ts.escrow_script(GUARD_XONLY, USER, fallback),
            ts.escrow_script(GUARD_XONLY, HP, fallback),
            ts.hp_payout_script(HP),
            ts.p2tr_script(pub(secret("fund test key"))[1:]))
        vid = H(USER, HP, *(v.to_bytes(8, "big")
                            for v in (9_000_000, 1_000_000, created)))
        terms = fv.VaultTermsV2(
            vault_id=vid, user_pubkey=USER, hp_pubkey=HP,
            p0_cents=9_000_000, mint_cents=1_000_000, created_at=created,
            vault_script=VAULT_SCRIPT, buffer_sats=BUFFER,
            settlement_scripts=scripts, cet_fee_sats=CET_FEE,
            guard_xonly=GUARD_XONLY)
        c = terms.collateral_sats
        check("buffered terms: canonical collateral and vault total",
              (c, terms.vault_sats) == (11_111_111, 22_228_615),
              f"C {c}, vault {terms.vault_sats}, created {created}")

        coins, change_scripts = {}, {}
        for owner, extra in (("user", 500_000), ("hp", 400_000)):
            addr = rpc("getnewaddress", "", "bech32", wallet=owner)
            txid = rpc("sendtoaddress", addr, f"{(c + extra) / 1e8:.8f}",
                       wallet="miner")
            coins[owner] = (txid, addr, c + extra)
            change = rpc("getnewaddress", "", "bech32", wallet=owner)
            change_scripts[owner] = bytes.fromhex(
                rpc("getaddressinfo", change, wallet=owner)["scriptPubKey"])
        rpc("generatetoaddress", 1, mine)
        inputs = []
        for owner, (txid, addr, sats) in coins.items():
            tx = rpc("getrawtransaction", txid, "true")
            out = next(o for o in tx["vout"]
                       if o["scriptPubKey"].get("address") == addr)
            assert round(out["value"] * 1e8) == sats
            inputs.append(fv.FundingInput(
                txid, out["n"], sats, owner,
                bytes.fromhex(out["scriptPubKey"]["hex"])))
        plan = fv.FundingPlan(terms, tuple(reversed(inputs)), FUNDING_FEE,
                              change_scripts["user"], change_scripts["hp"])
        check("frozen plan over confirmed coins: vault, changes, anchor",
              [v for v, _ in plan.outputs]
              == [22_228_615, 500_000 - 1_121 - BUFFER, 400_000 - 1_120, 240]
              and plan.outputs[0][1] == VAULT_SCRIPT
              and plan.outputs[-1][1] == bytes.fromhex("51024e73"),
              f"{[v for v, _ in plan.outputs]}, txid {plan.txid_hex[:16]}.., "
              f"{len(plan.raw)} non-witness bytes")
        judge("Core rejects the frozen bytes unsigned (builder builds "
              "no witness; signing is the wallet seam)", plan.raw, False)

        prevtxs = "[" + ",".join(
            '{"txid":"%s","vout":%d,"scriptPubKey":"%s","amount":%.8f}'
            % (i.txid_hex, i.vout, bytes(i.prev_script).hex(),
               i.value_sats / 1e8) for i in plan.inputs) + "]"
        def sign_with(wallet, raw_hex):
            return rpc("signrawtransactionwithwallet", raw_hex, prevtxs,
                       wallet=wallet)
        half = sign_with("user", plan.raw.hex())
        check("user wallet signs only its own input",
              not half["complete"]
              and rpc("decoderawtransaction", half["hex"])["txid"]
              == plan.txid_hex)
        judge("Core rejects funding signed by the user alone",
              half["hex"], False)

        # ------------------------------- bundle whole, before funding
        cets = bc.expected_cets(bc.BufferedTerms(9_000_000, 1_000_000, BUFFER),
                                scripts, CET_FEE, plan.txid_hex, 0)
        cet_txs = tuple((x.outcome_index, x.raw) for x in cets)
        sighashes = gc.sighashes_for_cets(cet_txs, terms.vault_sats,
                                          VAULT_SCRIPT, LEAF)
        by_txid = {}
        for x in cets: by_txid.setdefault(x.txid_hex, x.outcome_index)
        party = ps.PartySignatureBundle(
            "buffered",
            ps.party_context_digest("buffered", cet_txs, terms.vault_sats,
                                    VAULT_SCRIPT, LEAF),
            tuple(ps.PartyCetSignatures(t, SIGN["user"](sighashes[i]),
                                        SIGN["hp"](sighashes[i]))
                  for t, i in by_txid.items()))
        refund_raw = fv.expected_initial_refund(terms, plan.txid_hex, 0)
        refund_sighash = gc.tapscript_sighash(
            refund_raw, [(terms.vault_sats, VAULT_SCRIPT)], 0, LEAF)
        refund = fv.InitialRefund(
            refund_raw, SIGN["user"](refund_sighash), SIGN["hp"](refund_sighash),
            tuple(g(refund_sighash) for g in GUARD_SIGN))
        guards5 = (1, 2, 3, 4, 5)
        entries = tuple(
            cc.BundleEntry(tuple(s), i, b"\x02" + H("point", s, i), guards5,
                           tuple(tag("guard", g, tuple(s), i,
                                     b"\x02" + H("point", s, i))
                                 for g in guards5))
            for s, i in cc.expected_entries())
        envelope = fv.BundleEnvelope(
            vault_id=vid, terms_hash=terms.terms_hash,
            funding_txid_hex=plan.txid_hex, funding_vout=0, entries=entries,
            cet_txids_hex=tuple(sorted(by_txid)),
            refund_txids_hex=(txid_of(refund_raw),), cet_txs=cet_txs,
            party_signatures=party, initial_refund=refund)
        terms_sigs = {o: SIGN[o](terms.terms_hash) for o in ("user", "hp")}
        def terms_ok(owner, th, sig):   # real BIP-340, not a double
            try:
                ps.verify_plain_signature(
                    (USER if owner == "user" else HP)[1:], th, sig)
                return True
            except Exception:
                return False
        def guard_double(e, env):       # labelled seam, see docstring
            return all(s == tag("guard", g, tuple(e.subset), e.outcome_index,
                                bytes(e.adaptor_point))
                       for g, s in zip(e.guard_ids, e.guard_signatures, strict=True))

        bare = fv.FundingSession(plan, fv.ReplayRegistry())
        try:
            bare.verify_bundle(envelope, terms_sigs); refused = ""
        except fv.FundingError as exc:
            refused = str(exc)
        check("session with no guard verifier fails closed (the producer "
              "seam, in the builder's own words)",
              "gap item 2" in refused and bare.state == "frozen", refused[:90])

        session = fv.FundingSession(plan, fv.ReplayRegistry(),
                                    guard_signature_verifier=guard_double,
                                    terms_signature_verifier=terms_ok)
        t0 = time.time()
        summary = session.verify_bundle(envelope, terms_sigs)
        check("bundle verified whole against the frozen outpoint "
              "(guard adaptors: labelled doubles)",
              (summary["entries"], summary["cet_outcomes"],
               summary["distinct_cet_transactions"],
               summary["party_signatures_verified"],
               summary["refund_signatures_verified"])
              == (12_663, 603, 602, 1_204, 9),
              f"12,663 entries, 602 CETs, 1,204 party + 9 refund sigs, "
              f"{time.time() - t0:.1f} s")
        receipt = session.publish(lambda d, e: {"digest": d,
                                                "where": "local injected"})
        check("published receipt names the verified digest",
              receipt["digest"] == envelope.digest.hex(),
              receipt["digest"][:16] + "..")

        # ------------------------------------------------ fund, mined
        def broadcaster(raw):
            assert raw == plan.raw   # fund() hands over unsigned bytes
            both = sign_with("hp", sign_with("user", raw.hex())["hex"])
            assert both["complete"], both.get("errors")
            decoded = rpc("decoderawtransaction", both["hex"])
            check("witnesses added, txid the bundle signed against intact",
                  decoded["txid"] == plan.txid_hex,
                  f"vsize {decoded['vsize']}, weight {decoded['weight']}")
            judge("Core accepts the jointly signed funding transaction",
                  both["hex"], True)
            # One satoshi into the vault after signing, judged while
            # the inputs are still unspent: the witnesses no longer
            # commit to these outputs, so this is Core's signature
            # verdict, not a missing-inputs accident.
            raw = bytearray(bytes.fromhex(both["hex"]))
            at = raw.find(VAULT_SCRIPT) - 9   # value(8) + script len(1)
            raw[at] ^= 1
            judge("Core rejects funding tampered by one satoshi after "
                  "signing", bytes(raw), False)
            return rpc("sendrawtransaction", both["hex"])
        out = session.fund(broadcaster)
        rpc("generatetoaddress", 1, mine)
        confirmed = rpc("getrawtransaction", plan.txid_hex, "true")
        outs = [round(o["value"] * 1e8) for o in confirmed["vout"]]
        fee = sum(i.value_sats for i in plan.inputs) - sum(outs)
        check("funding mined, outputs and fee exact, state funded",
              session.state == "funded" and out["txid"] == plan.txid_hex
              and outs == [v for v, _ in plan.outputs]
              and fee == FUNDING_FEE and confirmed.get("confirmations", 0) >= 1
              and confirmed["vout"][0]["scriptPubKey"]["hex"]
              == VAULT_SCRIPT.hex(),
              f"{outs}, fee {fee} sats, {confirmed['vsize']} vB, "
              f"txid {plan.txid_hex}")
        utxo = rpc("gettxout", plan.txid_hex, 0)
        check("vault UTXO live at vout 0, anchor live last",
              round(utxo["value"] * 1e8) == 22_228_615
              and round(rpc("gettxout", plan.txid_hex, 3)["value"] * 1e8) == 240)
        try:
            session.registry.claim(vid.hex(), plan.txid_hex); replay = ""
        except fv.FundingError as exc:
            replay = str(exc)
        check("vault id stays claimed; replay refused", "replay" in replay)

        # -------------------------------------- the bundle's own refund
        def refund_tx(guard_ids):
            return witness_tx(refund_raw,
                              {i: refund.guard_signatures[i - 1]
                               for i in guard_ids},
                              refund.user_signature, refund.hp_signature)
        locktime = fv.initial_refund_locktime(terms)
        check("initial refund locktime is maturity + 14 days",
              locktime == terms.maturity + 14 * 86_400, f"{locktime}")
        judge("Core rejects the initial refund before its locktime",
              refund_tx(guards5), False)
        for i in range(12):   # mocktime past the locktime; MTP follows
            rpc("setmocktime", locktime + 3_600 + i * 600)
            rpc("generatetoaddress", 1, mine)
        judge("Core rejects four guards on the refund",
              refund_tx((1, 2, 3, 4)), False)
        judge("Core accepts guards 3-7 (all nine collected at setup)",
              refund_tx((3, 4, 5, 6, 7)), True)
        judge("Core accepts the initial refund, guards 1-5",
                        refund_tx(guards5), True)
        txid = rpc("sendrawtransaction", refund_tx(guards5).hex())
        rpc("generatetoaddress", 1, mine)
        confirmed = rpc("getrawtransaction", txid, "true")
        outs = [round(o["value"] * 1e8) for o in confirmed["vout"]]
        check("refund confirmed: Rust peg waterfall exact, conserves",
              txid == txid_of(refund_raw)
              and outs == [11_111_111, 11_109_871, 5_115, 1_278, 240]
              and sum(outs) + CET_FEE == 22_228_615
              and [o["scriptPubKey"]["hex"] for o in confirmed["vout"]]
              == [s.hex() for s in scripts.ordered()] + ["51024e73"]
              and confirmed.get("confirmations", 0) >= 1,
              f"{outs} + {CET_FEE}, {confirmed['vsize']} vB, txid {txid}")
        judge("Core rejects the same refund under guards 3-7 after confirmation",
              refund_tx((3, 4, 5, 6, 7)), False)
        check("vault UTXO gone after the refund",
              rpc("gettxout", plan.txid_hex, 0) in (None, ""))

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

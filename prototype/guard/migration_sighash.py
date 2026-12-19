"""Tapscript sighashes and witnesses for the buffered migration.

``buffered_migration.py`` closed the successor bundle, the amounts
and the exact non-witness bytes, and named what was left: "tapscript
sighashes, witnesses and regtest".  This module closes the sighashes
and the witnesses, in labelled emulation, and says plainly what it
does not close.  The regtest rehearsal is still not run -- and an
earlier claim needs correcting here, because it was wrong in this
tree: a Bitcoin node *is* present in this environment
(``~/.local/bin/bitcoind``, v32.1.0, checked 2026-12-18; it is not
on ``PATH``, which is how the earlier check missed it, and the
``prototype/regtest/`` rehearsals have used that path all along).
So regtest is a named next round with a node to run it on, not an
unavailable one.  Nothing here claims a node relayed, accepted or
mined anything, and no script was executed: what is proved is that
every signature a node would check verifies over the sighash a node
would compute, in the stack order the leaf demands, for the exact
bytes the ledger re-derived.

What each input actually needs, which the bytes alone hid.  A
migration transaction is not one guarded input: it is the old coin
plus declared top-ups, and a top-up in the ledger is any P2TR
outpoint above dust whose script the submitter declared.  Five old
guards and both parties signing the coin therefore do **not** make a
spendable transaction -- nobody had signed the money.  Worse, the
default sighash commits to every prevout amount and script, so a
top-up mis-stated by one satoshi silently invalidates the guards'
signatures on chain while every policy check here passes.  This
module makes that visible and checkable: the coin's BIP-342
tapscript sighash and one BIP-341 key-path sighash per top-up, all
``SIGHASH_DEFAULT``, and a witness is assembled or accepted only
when every input's signature verifies -- the top-up owner included,
over the amount and script the body declared.  A top-up that is not
key-path spendable by whoever offers it (a script-path coin, an
unspendable NUMS output, somebody else's coin) is refused by name
here instead of at broadcast.  Script-path top-ups stay a named
limit: the design's own top-ups are payout coins, and admitting an
arbitrary leaf is a policy decision no round has taken.

The leaf and control block are re-derived, never taken from the
submitter: the vault's single guarded leaf under the coin's own
epoch set, the escrow's guard leaf with the CLTV fallback as its
Merkle sibling, the NUMS internal key, and the control block is then
judged by the BIP-341 rules themselves (leaf hash, sorted branch,
tweak, output key and parity against the coin's inventoried script)
before any sighash is handed out.  Stack order is the leaf's, not a
convention: ``CHECKSIG``/``CHECKSIGADD`` pop the top first, so a
vault stack is ``[HP, user, G7..G1, leaf, control]`` and an escrow
guard stack ``[G7..G1, leaf, control]``, absent guards empty (the
one encoding BIP-342 counts as zero; a non-empty signature that
does not verify fails the script, so it is refused here, never
carried).  No annex, no ``SIGHASH`` byte: a 65-byte signature is a
different commitment than the one verified, and refuses.

Oracles, stated, no circular verification.  The tapscript sighash
is ``coverage/guard_crypto.tapscript_sighash`` imported, not a
second implementation -- the one pinned byte for byte to
Rust-printed sighashes in ``coverage/tests/test_guard_crypto.py``.
The key-path sighash is new code (the repository had none in
Python), so the tests pin it to the BIP-341 wallet test vectors
themselves: the nine-input ``keyPathSpending`` transaction, its
``SIGHASH_DEFAULT`` input, the published sighash and the published
witness signature verifying under the spent output key.  Control
blocks are pinned to the same vectors' one-leaf and two-leaf cases.
The witnessed bytes are read back with the chain tracker's parser
(``funding/confirmation_tracking.py``), which imports nothing from
the guard.

Named residues, never faked.  Signing is not wired into a guard
act: the ledger and custodied memory still burn domain-separated
policy statements over the event digest, and an old guard producing
a sighash signature through its own node -- with the decision memory
that must make signing two migrations of one coin impossible, not
merely refused after the fact -- is the coordination round this
module prepares and does not claim.  Until then these functions
take signatures and judge them; they hold no keys.  Top-up prevouts
stay claimed, not chain-verified: a signature verifying over a
declared amount proves the owner signed that declaration, not that
the coin exists at that amount.  The fee is capped in basis points
by the ledger and never judged against the witnessed virtual size
this module now reports; a fee a node would not relay is still
possible on paper.  Sigop budget, script execution and relay are
the regtest round's verdicts.  Labelled test keys, one process, no
mainnet, no real funds, no token.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import guard_policy as gp   # puts satd-oracle on the path
import bip340
import taproot_scripts as ts
import vault_migration as vm

_HERE = Path(__file__).resolve().parent
for _p in (_HERE.parent / "coverage", _HERE.parent / "funding"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
import confirmation_tracking as _ct  # noqa: E402  (the tracker parser)
import guard_crypto as gc  # noqa: E402  (Rust-vector-locked sighash)

__all__ = ["migration_signing_plan", "assemble_migration_witness",
           "verify_migration_witness", "keypath_sighash",
           "MAX_WITNESSED_TX_BYTES"]

#: Refused by size before parsing.  The largest honest shape is the
#: 4,096-byte non-witness ceiling's real content (17 inputs, 5 P2TR
#: outputs, well under a kilobyte) plus one guarded stack (nine
#: 64-byte slots, a ~313-byte leaf, a 65-byte control block) and 16
#: single-signature stacks -- under 3 kilobytes.  8,192 refuses
#: nothing honest and prices nothing by the submitter.
MAX_WITNESSED_TX_BYTES = 8_192

_KINDS = ("roll_vault_buffered", "migrate_escrow_tx")


def _err(message):
    raise gp.GuardError(message)


# --------------------------------------------------------- key path

def keypath_sighash(raw, prevouts, input_index):
    """BIP-341 key-path sighash, ``SIGHASH_DEFAULT``, no annex.

    The common signature message ``guard_crypto.tapscript_sighash``
    builds, with ``ext_flag`` 0 and no tapscript extension -- shared
    parser and shape refusals, one spend type apart.  Pinned in the
    tests to the BIP-341 wallet test vectors, sighash and published
    witness both, because new sighash code graded by itself proves
    nothing.
    """
    version, inputs, outputs, locktime = gc._parse_tx(raw)
    prevouts = list(prevouts)
    if len(prevouts) != len(inputs):
        raise gc.GuardCryptoError("one prevout per input, exactly")
    if not isinstance(input_index, int) or isinstance(input_index, bool) \
            or not 0 <= input_index < len(inputs):
        raise gc.GuardCryptoError("input index out of range")
    for value, script in prevouts:
        if not isinstance(value, int) or isinstance(value, bool) \
                or not 0 <= value <= gc.MAX_MONEY_SATS \
                or not isinstance(script, (bytes, bytearray)):
            raise gc.GuardCryptoError("prevout value or script invalid")
    sha = lambda b: hashlib.sha256(b).digest()  # noqa: E731
    msg = bytearray(b"\x00\x00")               # epoch, SIGHASH_DEFAULT
    msg += version + locktime
    msg += sha(b"".join(i[0] for i in inputs))
    msg += sha(b"".join(v.to_bytes(8, "little") for v, _ in prevouts))
    msg += sha(b"".join(gc._compact(len(s)) + bytes(s)
                        for _, s in prevouts))
    msg += sha(b"".join(i[2] for i in inputs))
    msg += sha(b"".join(v + gc._compact(len(s)) + s for v, s in outputs))
    msg += b"\x00"                             # key path, no annex
    msg += input_index.to_bytes(4, "little")
    return bip340._tagged_hash("TapSighash", bytes(msg))


# ----------------------------------------------------- control block

def _leaf_hash(script):
    return bip340._tagged_hash(
        "TapLeaf", b"\xc0" + gc._compact(len(script)) + bytes(script))


def _branch(left, right):
    first, second = sorted((left, right))
    return bip340._tagged_hash("TapBranch", first + second)


def _output_point(internal, root):
    tweak = int.from_bytes(
        bip340._tagged_hash("TapTweak", internal + root), "big")
    if tweak >= bip340._N:
        _err("TapTweak scalar out of range")
    point = bip340._point_add(
        bip340._lift_x(int.from_bytes(internal, "big")),
        bip340._point_mul(tweak))
    if point is None:
        _err("Taproot output key is infinity")
    return point


def _control_block(internal, leaves, index):
    """One leaf, or one of two with its sibling; BIP-341, exactly.

    The guarded trees have one leaf (vault) or two (escrow), never
    more, so the Merkle path is empty or one hash.  Parity is the
    output point's own, re-derived, never declared.
    """
    hashes = [_leaf_hash(leaf) for leaf in leaves]
    if len(hashes) == 1:
        root, path = hashes[0], b""
    elif len(hashes) == 2:
        root = _branch(*hashes)
        path = hashes[1 - index]
    else:
        _err("guarded trees have one or two leaves, never more")
    output = _output_point(internal, root)
    return bytes([0xC0 | (output[1] & 1)]) + internal + path


def _check_control_block(control, leaf, script):
    """The BIP-341 script-path rules, judged, not assumed.

    A control block this module built passes through the same gate a
    submitted one would: length ``33 + 32m``, leaf version ``0xc0``,
    internal key on the curve, sorted branches, and the tweak
    landing on the coin's inventoried output key with its parity.
    """
    if not isinstance(control, (bytes, bytearray)) \
            or len(control) < 33 or (len(control) - 33) % 32 \
            or (len(control) - 33) // 32 > 128:
        _err("control block is not 33 + 32m bytes")
    if control[0] & 0xFE != 0xC0:
        _err("leaf version is not tapscript 0xc0")
    internal = bytes(control[1:33])
    if bip340._lift_x(int.from_bytes(internal, "big")) is None:
        _err("control block internal key is not a curve point")
    root = _leaf_hash(leaf)
    for at in range(33, len(control), 32):
        root = _branch(root, bytes(control[at:at + 32]))
    output = _output_point(internal, root)
    if bytes(script) != b"\x51\x20" + output[0].to_bytes(32, "big") \
            or (control[0] & 1) != (output[1] & 1):
        _err("control block and leaf do not tweak to the coin's "
             "inventoried script, parity included; a leaf the coin "
             "never committed to spends nothing")
    return True


# ------------------------------------------------------------ the plan

def _context(ledger, body):
    """The judged act, its coin, prevouts, leaf and sighashes.

    ``ledger.prepare`` runs first and whole -- clocks, conservation,
    re-derived scripts, the strict byte parse -- so no sighash is
    ever computed over a transaction the ledger would refuse, and a
    coin already spent refuses by name instead of being signed
    twice.  Signing therefore stands before ``apply``, exactly where
    a broadcast would.
    """
    if not isinstance(body, dict) or body.get("kind") not in _KINDS:
        _err("only the exact-bytes acts carry sighashes here "
             f"({', '.join(_KINDS)}); a policy-only event has no "
             "transaction to sign")
    body = ledger.prepare(body)
    coin = ledger.coins[body["coin"]]
    topups = body["topups"] if body["kind"] == "roll_vault_buffered" \
        else [body["topup"]]
    raw = bytes.fromhex(body["tx_hex"])
    guards = tuple(bytes.fromhex(k) for k in ledger.sets[coin["epoch"]])
    if coin["kind"] == "vault":
        leaves = (ts.guarded_leaf(guards,
                                  bytes.fromhex(coin["user_pubkey"]),
                                  bytes.fromhex(coin["hp_pubkey"])),)
        index = 0
    else:
        party = coin["user_pubkey"] if coin["kind"] == "holder_escrow" \
            else coin["hp_pubkey"]
        leaves = ts.escrow_leaves(guards, bytes.fromhex(party),
                                  coin["fallback_locktime"])
        index = 0          # the guard leaf; the fallback is the sibling
    leaf = leaves[index]
    control = _control_block(ts.nums_internal_key(), leaves, index)
    _check_control_block(control, leaf, bytes.fromhex(coin["script"]))
    prevouts = [(coin["sats"], bytes.fromhex(coin["script"]))] + [
        (t["sats"], bytes.fromhex(t["script"])) for t in topups]
    try:
        coin_sighash = gc.tapscript_sighash(raw, prevouts, 0, leaf)
        topup_sighashes = [keypath_sighash(raw, prevouts, i + 1)
                           for i in range(len(topups))]
    except gc.GuardCryptoError as exc:
        _err(f"migration bytes carry no sighash: {exc}")
    return {"body": body, "coin": coin, "topups": topups, "raw": raw,
            "guards": guards, "leaf": leaf, "control": control,
            "prevouts": prevouts, "coin_sighash": coin_sighash,
            "topup_sighashes": topup_sighashes}


def migration_signing_plan(ledger, body):
    """What every signer must sign, named per input; no keys held.

    The coin's sighash is one 32-byte object five old guards (and,
    for a vault, both parties) plain-sign; each top-up has its own
    key-path sighash only its owner can sign.  Handing a guard the
    event digest instead of this is how a policy quorum and a
    spendable transaction stay two different things.
    """
    c = _context(ledger, body)
    vault = c["coin"]["kind"] == "vault"
    return {
        "kind": c["body"]["kind"], "coin": c["body"]["coin"],
        "epoch": c["coin"]["epoch"], "tx_bytes": len(c["raw"]),
        "coin_sighash": c["coin_sighash"].hex(),
        "coin_signers": ("at least 5 of the 7 old guards, the user "
                         "and the hedge provider" if vault else
                         "at least 5 of the 7 old guards"),
        "leaf": c["leaf"].hex(), "control_block": c["control"].hex(),
        "topups": [{"outpoint": f"{t['txid']}:{t['vout']}",
                    "sats": t["sats"], "script": t["script"],
                    "keypath_sighash": s.hex()}
                   for t, s in zip(c["topups"], c["topup_sighashes"], strict=True)],
        "sighash_type": "SIGHASH_DEFAULT, no annex, every prevout "
                        "amount and script committed",
        "prevouts_chain_verified": False}


# --------------------------------------------------------- signatures

def _signature(value, what):
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    elif isinstance(value, str) and len(value) == 128 and all(
            ch in "0123456789abcdef" for ch in value):
        raw = bytes.fromhex(value)
    else:
        _err(f"{what} is not a 64-byte SIGHASH_DEFAULT signature; a "
             "65-byte form commits to a sighash type nobody verified")
    if len(raw) != 64:
        _err(f"{what} is not a 64-byte SIGHASH_DEFAULT signature")
    return raw


def _guard_slots(c, entries):
    """Seven slots, at least five real, each judged in its own seat."""
    if not isinstance(entries, (list, tuple)) or len(entries) > 7:
        _err("guard signatures are at most the seven old seats, "
             "counted before any cryptography")
    slots = {}
    for entry in entries:
        if not isinstance(entry, dict) \
                or set(entry) != {"guard_id", "signature"} \
                or not gp._is_int(entry["guard_id"]) \
                or not 1 <= entry["guard_id"] <= 7 \
                or entry["guard_id"] in slots:
            _err("malformed or repeated guard seat; one signature "
                 "per old seat, never one key counted twice")
        seat = entry["guard_id"]
        signature = _signature(entry["signature"], f"guard {seat}")
        if not bip340.schnorr_verify(c["guards"][seat - 1],
                                     c["coin_sighash"], signature):
            _err(f"guard {seat} signature does not verify over the "
                 f"coin sighash under the epoch {c['coin']['epoch']} "
                 "set; a current key, another transaction, a "
                 "mis-stated top-up or the event digest is not this "
                 "spend")
        slots[seat] = signature
    if len(slots) < ts.GUARD_THRESHOLD:
        _err(f"{len(slots)} old guard signature(s), below the "
             f"{ts.GUARD_THRESHOLD} the leaf demands; no flag, no "
             "override, below quorum is the author's decision")
    return slots


def _stacks(c, signatures):
    vault = c["coin"]["kind"] == "vault"
    wanted = {"guards", "topups"} | ({"user", "hp"} if vault else set())
    if not isinstance(signatures, dict) or set(signatures) != wanted:
        _err(f"this spend is signed by exactly {sorted(wanted)}; "
             "extra or missing signers are another act")
    if not isinstance(signatures["topups"], (list, tuple)) \
            or len(signatures["topups"]) != len(c["topups"]):
        _err(f"{len(c['topups'])} top-up input(s) need that many "
             "owner signatures; guards signing the coin do not sign "
             "the money")
    slots = _guard_slots(c, signatures["guards"])
    stack = []
    if vault:
        for name, pubkey in (("hp", c["coin"]["hp_pubkey"]),
                             ("user", c["coin"]["user_pubkey"])):
            signature = _signature(signatures[name], name)
            if not bip340.schnorr_verify(bytes.fromhex(pubkey)[1:],
                                         c["coin_sighash"], signature):
                _err(f"the {name} signature does not verify over the "
                     "coin sighash; the vault leaf needs both "
                     "parties, whoever else signed")
            stack.append(signature)
    stack += [slots.get(seat, b"") for seat in range(7, 0, -1)]
    stack += [c["leaf"], c["control"]]
    stacks = [stack]
    for i, (topup, sighash, value) in enumerate(zip(
            c["topups"], c["topup_sighashes"], signatures["topups"], strict=True)):
        signature = _signature(value, f"top-up {i + 1}")
        if not bip340.schnorr_verify(bytes.fromhex(topup["script"])[2:],
                                     sighash, signature):
            _err(f"top-up {i + 1} signature does not verify under "
                 "its declared output key over its key-path sighash; "
                 "a script-path coin, somebody else's coin, or an "
                 "amount the owner never signed funds no migration")
        stacks.append([signature])
    return stacks


def _vsize(raw, witnessed):
    weight = 3 * len(raw) + len(witnessed)
    return -(-weight // 4)


def assemble_migration_witness(ledger, body, signatures):
    """The witnessed transaction, only if every input verifies.

    Returns ``(witnessed_bytes, summary)``.  The summary reports the
    virtual size and the fee rate the ledger's basis-point cap never
    judged, so a fee no node would relay is a number, not a surprise
    at broadcast.
    """
    if not isinstance(signatures, dict) \
            or not isinstance(signatures.get("guards"), (list, tuple)) \
            or len(signatures["guards"]) > 7 \
            or not isinstance(signatures.get("topups"), (list, tuple)) \
            or len(signatures["topups"]) > vm.MAX_MIGRATION_TOPUPS:
        _err("at most the seven old seats and the ledger's top-up "
             "cap, counted before the act is re-derived or any "
             "cryptography runs")
    c = _context(ledger, body)
    stacks = _stacks(c, signatures)
    _, inputs, _, _ = gc._parse_tx(c["raw"])
    if len(inputs) != len(stacks):       # the ledger already bound it
        _err("inputs and witness stacks disagree")
    witness = b"".join(
        gc._compact(len(stack)) + b"".join(
            gc._compact(len(item)) + item for item in stack)
        for stack in stacks)
    witnessed = c["raw"][:4] + b"\x00\x01" + c["raw"][4:-4] \
        + witness + c["raw"][-4:]
    vsize = _vsize(c["raw"], witnessed)
    return witnessed, {
        "kind": c["body"]["kind"], "inputs": len(stacks),
        "guard_signatures": sum(1 for item in stacks[0]
                                if len(item) == 64)
        - (2 if c["coin"]["kind"] == "vault" else 0),
        "topup_signatures": len(stacks) - 1,
        "tx_bytes": len(c["raw"]), "witnessed_bytes": len(witnessed),
        "vsize": vsize, "fee_sats": c["body"]["fee_sats"],
        "fee_milli_sat_per_vbyte": c["body"]["fee_sats"] * 1000 // vsize,
        "script_executed": False,
        "node_verdict": "not run: regtest is the named next round, "
                        "and a node is present in this environment"}


def verify_migration_witness(ledger, body, witnessed):
    """Judge witnessed bytes from anywhere against the judged act.

    The tracker's parser reads them (an owner that imports nothing
    from the guard), the stripped bytes must be the ledger's exact
    transaction, and every stack is then judged item for item: exact
    length (an annex or an extra element is another spend), the
    re-derived leaf and control block, absent guards empty and
    present ones verifying in their seat, both parties for a vault,
    one key-path signature per top-up.  A garbage-witness variant of
    the right txid -- the thing a txid alone can never exclude --
    dies here.
    """
    if not isinstance(witnessed, (bytes, bytearray)) \
            or len(witnessed) > MAX_WITNESSED_TX_BYTES:
        _err(f"a witnessed migration is at most "
             f"{MAX_WITNESSED_TX_BYTES} bytes; refusing this one by "
             "its size, before parsing")
    c = _context(ledger, body)
    witnessed = bytes(witnessed)
    try:
        tx = _ct.parse_tx_any(witnessed)
        stripped = _ct.strip_witness(witnessed)
    except _ct.TrackingError as exc:
        _err(f"witnessed bytes refused by the tracker parser: {exc}")
    if not tx["segwit"] or stripped != c["raw"]:
        _err("the witnessed bytes do not strip to the ledger's exact "
             "transaction; one satoshi, script or input moved "
             "anywhere is a different act wearing a witness")
    vault = c["coin"]["kind"] == "vault"
    stacks = tx["witness"]
    if len(stacks) != 1 + len(c["topups"]):
        _err("one witness stack per input, exactly")
    stack = stacks[0]
    if len(stack) != (11 if vault else 9):
        _err(f"the coin stack is {len(stack)} items, not the "
             f"{11 if vault else 9} the leaf demands; an annex or an "
             "extra element is another spend")
    if stack[-2] != c["leaf"] or stack[-1] != c["control"]:
        _err("the leaf or control block is not the re-derived one "
             "for this coin's epoch; a leaf the coin never committed "
             "to, or the current set's leaf, spends nothing")
    _check_control_block(stack[-1], stack[-2],
                         bytes.fromhex(c["coin"]["script"]))
    at = 0
    if vault:
        for name, pubkey in (("hp", c["coin"]["hp_pubkey"]),
                             ("user", c["coin"]["user_pubkey"])):
            if len(stack[at]) != 64 or not bip340.schnorr_verify(
                    bytes.fromhex(pubkey)[1:], c["coin_sighash"],
                    stack[at]):
                _err(f"the {name} slot does not verify over the coin "
                     "sighash")
            at += 1
    present = 0
    for seat in range(7, 0, -1):
        item, at = stack[at], at + 1
        if not item:
            continue
        if len(item) != 64 or not bip340.schnorr_verify(
                c["guards"][seat - 1], c["coin_sighash"], item):
            _err(f"guard seat {seat} carries a non-empty signature "
                 "that does not verify in its seat; BIP-342 fails "
                 "the script for that, it does not count it zero")
        present += 1
    if present < ts.GUARD_THRESHOLD:
        _err(f"{present} old guard signature(s) in the stack, below "
             f"the {ts.GUARD_THRESHOLD} the leaf demands")
    for i, (topup, sighash) in enumerate(
            zip(c["topups"], c["topup_sighashes"], strict=True)):
        stack = stacks[i + 1]
        if len(stack) != 1 or len(stack[0]) != 64 \
                or not bip340.schnorr_verify(
                    bytes.fromhex(topup["script"])[2:], sighash,
                    stack[0]):
            _err(f"top-up {i + 1} stack is not one key-path "
                 "signature verifying under its declared output key")
    return {"kind": c["body"]["kind"], "guard_signatures": present,
            "topup_signatures": len(c["topups"]),
            "witnessed_bytes": len(witnessed),
            "vsize": _vsize(c["raw"], witnessed),
            "script_executed": False}

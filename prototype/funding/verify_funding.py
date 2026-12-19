"""Independent verifier for a guarded-vault v2 funding transaction.

Independence, concretely: this module imports nothing from
``funding_v2.py``.  It takes the serialized bytes and a plain-data
declaration (terms, inputs with values and owners, fee, change
scripts), parses the transaction itself, re-derives the vault id and
collateral from the terms with its own arithmetic, recomputes what
each party must contribute and get back, and refuses any byte-level
divergence: wrong version, locktime or sequence (an RBF-signalling
sequence included), non-empty scriptSig, trailing bytes, an input
missing, extra, reordered or duplicated, the vault anywhere but
vout 0, a satoshi of vault value or change wrong, a swapped vault or
change script, a missing or resized anchor, or a fee that is not
exactly the declared one.

The buffer is restated here too, not imported, and it is not a free
declaration: since the council decision in ``UNBUFFERED_DECISION.md``
the buffered form is the only fundable one, so ``buffer_sats`` must
equal the policy amount this module recomputes itself (300 bps/yr
for the seven-day cycle, ceiling, on the re-derived collateral) --
zero, shrunken and inflated buffers are refused by name even when
the bytes are internally consistent, because a builder bug or a
swapped declaration must not be the thing that reopens the
downgrade.  Vout 0 pays ``2C + buffer`` in one UTXO, the user side
owes the buffer on top of its collateral (the issuer pre-funds it
with the lock), the hedge provider owes collateral alone, and
``2C + buffer`` stays inside the money supply.  Checking the 603
buffered CETs that spend that output is
``coverage/buffered_coverage.py``, before funding, not this module.

What it cannot check, stated: that the P2TR vault script really is
the NUMS + guard leaf (Rust ``guarded.rs`` derives it), that declared
input values match the chain, or any signature.  It proves the bytes
are the joint funding transaction the terms describe -- no more.

Constants are restated here on purpose (an imported constant cannot
disagree with itself); a test pins both copies against the Rust
sources.
"""

from __future__ import annotations

import hashlib

__all__ = ["FundingTxError", "verify_funding_tx", "parse_tx"]

ANCHOR_SATS = 240
ANCHOR_SCRIPT = bytes.fromhex("51024e73")
DUST_SATS = 330
MIN_COLLATERAL_SATS = 2648
STABILITY_FEE_BPS_ANNUAL = 300   # guard policy; pinned by test
BUFFER_DAYS = 7                  # one 604,800-second vault life

# TX_FORMAT.md D10, declared: the pre-broadcast CLI gate refuses a
# raw transaction past 100,000 bytes, and witness serialization is
# never shorter than the frozen form, so the same cap here refuses
# nothing that could ever broadcast.  The largest fixed-shape honest
# transaction in the design is 236 bytes (five-output CET/refund);
# funding scales at 41 bytes per input, so 100,000 still admits
# about 2,400 inputs -- a 423x margin on the fixed shapes, not a
# guess.  Uncapped was not fast, it was unbounded.
MAX_RAW_TX_BYTES = 100_000
MAX_MONEY_SATS = 21_000_000 * 100_000_000


class FundingTxError(ValueError):
    """The bytes are not the funding transaction the terms describe."""


class _Reader:
    def __init__(self, raw):
        self.raw, self.at = raw, 0

    def take(self, n):
        if self.at + n > len(self.raw):
            raise FundingTxError("transaction truncated")
        out = self.raw[self.at:self.at + n]
        self.at += n
        return out

    def uint(self, n):
        return int.from_bytes(self.take(n), "little")

    def varint(self):
        first = self.take(1)[0]
        if first < 0xFD:
            return first
        n = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
        value = self.uint(n)
        floor = {2: 0xFD, 4: 0x10000, 8: 0x100000000}[n]
        if value < floor:
            raise FundingTxError("non-canonical varint")
        return value


def parse_tx(raw):
    if not isinstance(raw, (bytes, bytearray)):
        raise FundingTxError("raw transaction must be bytes")
    if len(raw) > MAX_RAW_TX_BYTES:
        raise FundingTxError(
            f"raw transaction is {len(raw)} bytes, past the "
            f"{MAX_RAW_TX_BYTES}-byte Phase 1 cap; refused unparsed")
    r = _Reader(bytes(raw))
    # TX_FORMAT.md D7 closed 2026-12-18y: the version is a signed
    # int32 in Bitcoin's own serialization (nVersion), so all-ones
    # is -1 here as in btc_proof and the CLI, never 2^32-1 -- an
    # unsigned reading would also make -1 look >= 2, the BIP 68
    # gate.  Which versions are acceptable stays caller policy.
    version = int.from_bytes(r.take(4), "little", signed=True)
    # TX_FORMAT.md D5/D6/D8 at this owner: the frozen form says what
    # its callers used to re-check.  A zero input count is the segwit
    # marker or an empty transaction -- refused by name, never
    # misread with the flag as an output count (D6).  Duplicate
    # outpoints, no outputs and values outside the money supply
    # (per output and summed) are consensus shape, as at the chain
    # parsers; coinbase shape and version stay caller policy.
    count = r.varint()
    if count == 0:
        raise FundingTxError("no inputs (or a witness marker): the "
                             "frozen form here is non-witness")
    inputs, seen = [], set()
    for _ in range(count):
        txid = r.take(32)[::-1].hex()
        vout = r.uint(4)
        if (txid, vout) in seen:
            raise FundingTxError("duplicate input outpoint; the same "
                                 "coin cannot be spent twice in one "
                                 "transaction")
        seen.add((txid, vout))
        script_sig = r.take(r.varint())
        inputs.append({"txid": txid, "vout": vout,
                       "script_sig": script_sig, "sequence": r.uint(4)})
    outputs, total = [], 0
    for _ in range(r.varint()):
        value = r.uint(8)
        if value > MAX_MONEY_SATS:
            raise FundingTxError(f"output value {value} sats is "
                                 "outside the money supply")
        total += value
        if total > MAX_MONEY_SATS:
            raise FundingTxError("outputs exceed the money supply")
        outputs.append((value, r.take(r.varint())))
    if not outputs:
        raise FundingTxError("transaction with no outputs")
    locktime = r.uint(4)
    if r.at != len(r.raw):
        raise FundingTxError("trailing bytes after locktime")
    return {"version": version, "inputs": inputs,
            "outputs": outputs, "locktime": locktime}


def verify_funding_tx(raw, declaration):
    d = declaration
    # Terms, re-derived here rather than trusted.
    h = hashlib.sha256()
    h.update(bytes.fromhex(d["user_pubkey"]))
    h.update(bytes.fromhex(d["hp_pubkey"]))
    for key in ("p0_cents", "mint_cents", "created_at"):
        h.update(int(d[key]).to_bytes(8, "big"))
    if h.hexdigest() != d["vault_id"].lower():
        raise FundingTxError("declared vault_id does not re-derive")
    collateral = int(d["mint_cents"]) * 100_000_000 // int(d["p0_cents"])
    if collateral < MIN_COLLATERAL_SATS:
        raise FundingTxError("collateral below the v2 minimum")
    buffer = d.get("buffer_sats", 0)
    if not isinstance(buffer, int) or isinstance(buffer, bool) or buffer < 0:
        raise FundingTxError("buffer_sats must be a non-negative integer")
    if 2 * collateral + buffer > 21_000_000 * 100_000_000:
        raise FundingTxError("2C + buffer exceeds the 21M BTC money supply")
    # The policy buffer, ceiling arithmetic restated: the unbuffered
    # form and its shrunken neighbours do not fund, whatever the
    # bytes say (UNBUFFERED_DECISION.md).
    policy = -(-(collateral * STABILITY_FEE_BPS_ANNUAL * BUFFER_DAYS)
               // (10_000 * 365))
    if buffer != policy:
        raise FundingTxError(
            f"declared buffer {buffer} sats is not the policy buffer "
            f"{policy} sats for this collateral; unbuffered, shrunken "
            "and inflated forms are refused, not verified smaller")
    fee = int(d["fee_sats"])
    if fee < 1:
        raise FundingTxError("fee must be positive")

    tx = parse_tx(raw)
    if tx["version"] != 2 or tx["locktime"] != 0:
        raise FundingTxError("version must be 2 and locktime 0")

    declared = d["inputs"]
    if len(tx["inputs"]) != len(declared):
        raise FundingTxError("input count differs from the declaration")
    seen = set()
    for got, want in zip(tx["inputs"], declared, strict=True):
        if (got["txid"], got["vout"]) != (want["txid"].lower(), want["vout"]):
            raise FundingTxError("input missing, extra or reordered")
        if (got["txid"], got["vout"]) in seen:
            raise FundingTxError("same outpoint spent twice")
        seen.add((got["txid"], got["vout"]))
        if got["script_sig"]:
            raise FundingTxError("SegWit funding inputs carry no scriptSig")
        if got["sequence"] != 0xFFFFFFFF:
            raise FundingTxError(
                "sequence is not final: RBF or timelock signalling on a "
                "transaction 12,663 signatures point at is refused")
        prev = bytes.fromhex(want["prev_script"])
        if not ((len(prev) == 22 and prev[:2] == b"\x00\x14")
                or (len(prev) == 34 and prev[:2] in (b"\x00\x20", b"\x51\x20"))):
            raise FundingTxError("declared input is not SegWit")

    # Money, recomputed: each side owes collateral plus its fixed
    # share of fee+anchor (user the odd satoshi), the user side owes
    # the pre-funded buffer as well, change is the rest.
    extra = fee + ANCHOR_SATS
    shares = {"user": extra - extra // 2, "hp": extra // 2}
    expected = [(2 * collateral + buffer, bytes.fromhex(d["vault_script"]))]
    if len(expected[0][1]) != 34 or expected[0][1][:2] != b"\x51\x20":
        raise FundingTxError("vault script is not P2TR")
    for owner in ("user", "hp"):
        have = sum(i["value_sats"] for i in declared if i["owner"] == owner)
        if not any(i["owner"] == owner for i in declared):
            raise FundingTxError(f"{owner} contributes nothing")
        change = (have - collateral - shares[owner]
                  - (buffer if owner == "user" else 0))
        if change < 0:
            raise FundingTxError(f"{owner} inputs do not cover collateral "
                                 "plus fee/anchor share"
                                 + (" plus buffer" if owner == "user" else ""))
        if 0 < change <= DUST_SATS:
            raise FundingTxError(f"{owner} change is dust")
        if change:
            expected.append((change,
                             bytes.fromhex(d[f"{owner}_change_script"])))
    expected.append((ANCHOR_SATS, ANCHOR_SCRIPT))

    if tx["outputs"] != expected:
        raise FundingTxError(
            f"outputs diverge from the terms: got "
            f"{[(v, s.hex()) for v, s in tx['outputs']]}, expected "
            f"{[(v, s.hex()) for v, s in expected]}")
    paid = sum(i["value_sats"] for i in declared) - sum(v for v, _ in tx["outputs"])
    if paid != fee:
        raise FundingTxError(f"transaction pays {paid} sats of fee, "
                             f"terms declare {fee}")
    txid = hashlib.sha256(hashlib.sha256(bytes(raw)).digest()).digest()[::-1].hex()
    return {"txid": txid, "collateral_sats": collateral,
            "buffer_sats": buffer,
            "vault_sats": 2 * collateral + buffer, "fee_sats": fee,
            "inputs": len(declared), "outputs": len(tx["outputs"]),
            "raw_bytes": len(raw)}

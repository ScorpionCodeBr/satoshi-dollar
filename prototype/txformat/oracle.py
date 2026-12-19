"""Independent transaction-format parity oracle (2026-12-18).

The residue this closes the evidence half of: "one transaction
format across bridge, funding, regtest vault and FROST".  This
module edits nothing it judges.  It carries

  * one strict reference parser for Bitcoin wire bytes, written
    from the serialization rules themselves (canonical compact
    sizes, marker 0x00 with flag exactly 0x01, no trailing bytes,
    bounded counts checked against the bytes actually present
    before any loop, txid over the stripped bytes *as serialized*,
    never over a re-encoding);
  * adapters that normalize every importable parser in the
    repository to one shape, so agreement is compared field by
    field instead of asserted;
  * canonical vectors whose bytes are produced by importing the
    real producers (funding plan, CET, initial refund, roll, CPFP
    child and its witness assembly, bridge emulation) plus the
    Rust-printed CET bytes already pinned in the coverage tests;
  * the adversarial mutations the tests run against every parser.

What it deliberately is not: a new format anyone adopted.  The
reference rules are Bitcoin's; TX_FORMAT.md records which modules
already match them, which diverge (named defects, with severity
and location, unfixed here), and which formats are honestly not
Bitcoin wire bytes at all (the bridge emulation's canonical JSON).
FROST has no transaction serialization: it signs messages and
sighashes other modules build, verified by inventory, not assumed.

No real money, no network, no mainnet bytes: every vector is built
from hashed test labels.
"""

from __future__ import annotations

import hashlib
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROTO = HERE.parent
for _d in ("funding", "coverage", "regtest", "cli", "bridge", "guard"):
    _p = str(PROTO / _d)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import btc_proof as bp            # noqa: E402  regtest SPV parser
import buffered_coverage as bc    # noqa: E402  CET producer + reader
import buffered_guard as bg       # noqa: E402  roll/refund producer
import chains                     # noqa: E402  bridge emulation format
import confirmation_tracking as ct  # noqa: E402  chain-evidence parser
import funding_cpfp as fc         # noqa: E402  anchor child
import funding_v2 as fv           # noqa: E402  funding + refund producer
import guard_crypto as gc         # noqa: E402  sighash parser
import satd as cli                # noqa: E402  pre-broadcast parser
import verify_funding as vf       # noqa: E402  frozen-form parser

__all__ = ["TxFormatError", "parse_reference", "PARSERS", "vectors",
           "mutations", "timed", "dsha256"]


class TxFormatError(ValueError):
    """The bytes are not one strict Bitcoin wire transaction."""


def dsha256(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


# ------------------------------------------------------- reference parser

def parse_reference(raw):
    """Strict Bitcoin wire parse; the yardstick, not a new format.

    Counts are bounded by the minimum serialized size of what they
    count before any loop runs, so a count claim can never drive
    allocation or iteration past the bytes present.  The version
    is reported as Bitcoin serializes it, a signed int32
    (nVersion): all-ones is -1, never 2^32-1, which unsigned
    would also pass a >= 2 BIP 68 gate.  Output values stay
    unsigned here and are flagged over-supply rather than refused,
    so the layer that refuses them remains visible.  Consensus questions above the
    serialization layer (duplicate outpoints, coinbase shape,
    money supply, superfluous witness) are reported as flags, not
    refusals: which layer refuses them is exactly where the
    repository's parsers differ, and the oracle must see it.
    """
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        raise TxFormatError("raw transaction must be non-empty bytes")
    raw = bytes(raw)
    at = 0

    def take(n):
        nonlocal at
        if n < 0 or at + n > len(raw):
            raise TxFormatError("transaction truncated")
        out, at = raw[at:at + n], at + n
        return out

    def uint(n):
        return int.from_bytes(take(n), "little")

    def varint():
        first = take(1)[0]
        if first < 0xFD:
            return first
        n = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
        value = uint(n)
        if value < {2: 0xFD, 4: 0x10000, 8: 0x100000000}[n]:
            raise TxFormatError("non-canonical varint")
        return value

    def counted(min_each, what):
        n = varint()
        if n > (len(raw) - at) // min_each + 1:
            raise TxFormatError(f"{what} count {n} impossible for "
                                f"{len(raw)} bytes")
        return n

    version = int.from_bytes(take(4), "little", signed=True)
    segwit = False
    if raw[at:at + 1] == b"\x00":
        take(1)
        if take(1) != b"\x01":
            raise TxFormatError("segwit flag is not exactly 0x01")
        segwit = True
    body_start = at
    inputs = []
    for _ in range(counted(41, "input")):
        prev = take(32)
        vout = uint(4)
        script = take(varint())
        inputs.append({"prev_txid_internal": prev,
                       "txid": prev[::-1].hex(), "vout": vout,
                       "script_sig": script, "sequence": uint(4)})
    if not inputs:
        raise TxFormatError("transaction with no inputs")
    outputs = []
    for _ in range(counted(9, "output")):
        value = uint(8)
        outputs.append((value, take(varint())))
    if not outputs:
        raise TxFormatError("transaction with no outputs")
    body_end = at
    witness = [[] for _ in inputs]
    if segwit:
        witness = []
        for _ in inputs:
            stack = [take(varint()) for _ in range(counted(1, "witness"))]
            witness.append(stack)
    locktime = uint(4)
    if at != len(raw):
        raise TxFormatError("trailing bytes after locktime")
    stripped = raw[:4] + raw[body_start:body_end] + raw[-4:]
    outpoints = [(i["prev_txid_internal"], i["vout"]) for i in inputs]
    return {
        "version": version, "segwit": segwit, "inputs": inputs,
        "outputs": outputs, "witness": witness, "locktime": locktime,
        "stripped": stripped,
        "txid": dsha256(stripped)[::-1].hex(),
        "wtxid": dsha256(raw)[::-1].hex() if segwit
                 else dsha256(stripped)[::-1].hex(),
        "duplicate_inputs": len(set(outpoints)) != len(outpoints),
        "coinbase": len(inputs) == 1
                    and inputs[0]["prev_txid_internal"] == bytes(32)
                    and inputs[0]["vout"] == 0xFFFFFFFF,
        "superfluous_witness": segwit and not any(witness),
        "over_money_supply": any(v > 21_000_000 * 100_000_000
                                 for v, _ in outputs),
    }


def _shape(version, inputs, outputs, locktime, segwit=None, txid=None):
    """One comparable shape: (txid_display, vout, script_sig, seq)."""
    return {"version": version, "segwit": segwit,
            "inputs": tuple(inputs), "outputs": tuple(outputs),
            "locktime": locktime, "txid": txid}


def _from_reference(raw):
    t = parse_reference(raw)
    return _shape(t["version"],
                  [(i["txid"], i["vout"], i["script_sig"], i["sequence"])
                   for i in t["inputs"]],
                  t["outputs"], t["locktime"], t["segwit"], t["txid"])


def _from_btc_proof(raw):
    t = bp.parse_tx(raw)
    return _shape(t["version"],
                  [(i["prev_txid_internal"][::-1].hex(), i["vout"],
                    i["script_sig"], i["sequence"]) for i in t["inputs"]],
                  [(o["value_sats"], o["script_pubkey"])
                   for o in t["outputs"]],
                  t["locktime"], t["segwit"],
                  t["txid_internal"][::-1].hex())


def _from_confirmation(raw):
    t = ct.parse_tx_any(raw)
    return _shape(t["version"],
                  [(i["txid"], i["vout"], i["script_sig"], i["sequence"])
                   for i in t["inputs"]],
                  t["outputs"], t["locktime"], t["segwit"], ct.txid_of(raw))


def _from_verify_funding(raw):
    t = vf.parse_tx(raw)
    return _shape(t["version"],
                  [(i["txid"], i["vout"], i["script_sig"], i["sequence"])
                   for i in t["inputs"]],
                  t["outputs"], t["locktime"])


def _from_guard_crypto(raw):
    version, inputs, outputs, locktime = gc._parse_tx(raw)
    # guard_crypto keeps the four bytes (the sighash wants
    # bytes); read as the signed int32 they are.
    return _shape(int.from_bytes(version, "little", signed=True),
                  [(op[:32][::-1].hex(),
                    int.from_bytes(op[32:], "little"), sig,
                    int.from_bytes(seq, "little"))
                   for op, sig, seq in inputs],
                  [(int.from_bytes(v, "little"), s) for v, s in outputs],
                  int.from_bytes(locktime, "little"))


def _from_buffered_coverage(raw):
    version, inputs, outputs, locktime = bc._parse_outputs(raw, 0)
    return _shape(version, inputs, outputs, locktime)


# Every importable Bitcoin-wire parser in the repository, by the
# name TX_FORMAT.md uses.  The CLI parser returns only a txid and
# refuses unsigned drafts, so it is judged separately, not forced
# into this shape.  The Solidity and Rust sides cannot be imported
# here; TX_FORMAT.md states their rules from source and the tests
# pin the Rust-printed bytes and the Solidity source clauses.
PARSERS = {
    "reference": _from_reference,
    "regtest.btc_proof.parse_tx": _from_btc_proof,
    "funding.confirmation_tracking.parse_tx_any": _from_confirmation,
    "funding.verify_funding.parse_tx": _from_verify_funding,
    "coverage.guard_crypto._parse_tx": _from_guard_crypto,
    "coverage.buffered_coverage._parse_outputs":
        _from_buffered_coverage,
}
LEGACY_ONLY = ("funding.verify_funding.parse_tx",
               "coverage.guard_crypto._parse_tx",
               "coverage.buffered_coverage._parse_outputs")


# ---------------------------------------------------------------- vectors

def _h(*parts):
    return hashlib.sha256(b"".join(
        p if isinstance(p, bytes) else str(p).encode()
        for p in parts)).digest()


def _p2tr(label):
    return b"\x51\x20" + _h("txformat", label)


def _p2wpkh(label):
    return b"\x00\x14" + _h("txformat", label)[:20]


def make_plan():
    """A real funding plan from the real producer, test labels only.

    Keys and scripts are hashed labels, not curve points: the
    producer validates shapes, and wire parity is what is judged
    here -- script and signature validity are proved elsewhere and
    never claimed from these bytes.
    """
    user, hp = b"\x02" + _h("txformat user"), b"\x02" + _h("txformat hp")
    terms = fv.VaultTermsV2(
        vault_id=_h(user, hp, *(v.to_bytes(8, "big") for v in
                                (9_000_000, 1_000_000, 1_700_000_000))),
        user_pubkey=user, hp_pubkey=hp, p0_cents=9_000_000,
        mint_cents=1_000_000, created_at=1_700_000_000,
        vault_script=_p2tr("vault"), buffer_sats=6_393,
        settlement_scripts=bc.SettlementScripts(
            _p2tr("a"), _p2tr("b"), _p2tr("c"), _p2tr("d")),
        cet_fee_sats=1_000,
        guard_xonly=tuple(_h("txformat guard", i) for i in range(7)))
    c = terms.collateral_sats
    plan = fv.FundingPlan(
        terms,
        (fv.FundingInput(_h("txformat user coin").hex(), 0, c + 500_000,
                         "user", _p2wpkh("u")),
         fv.FundingInput(_h("txformat hp coin").hex(), 1, c + 400_000,
                         "hp", _p2wpkh("h"))),
        300, _p2wpkh("user change"), _p2wpkh("hp change"))
    return terms, plan


def rust_printed_cets():
    """CET bytes the Rust example printed, read from their pin.

    ``coverage/tests/test_guard_crypto.py`` pins raw transactions
    printed by ``satd-vault``'s vector example (the ``bitcoin``
    crate's consensus serializer).  Reading them from that file,
    never copying them here, keeps one pin: if the Rust bytes move,
    this oracle judges the new bytes.
    """
    text = (PROTO / "coverage" / "tests"
            / "test_guard_crypto.py").read_text()
    found = dict(re.findall(r"^(\w+_raw) ([0-9a-f]+)$", text, re.M))
    if len(found) < 4:
        raise TxFormatError("Rust-printed CET pins not found where "
                            "TX_FORMAT.md says they live")
    return {name: bytes.fromhex(raw) for name, raw in sorted(found.items())}


def vectors():
    """Name -> (bytes, producer) for every real producer reachable."""
    terms, plan = make_plan()
    coin = fc.BumperInput(_h("txformat bumper").hex(), 2, 200_000,
                          _p2wpkh("bumper"))
    child = fc.build_anchor_cpfp(plan, (coin,), _p2wpkh("back"), 50_000)
    cet = bc._raw_tx(plan.txid_hex, 0,
                     [(1_000_000, _p2tr("a")), (500_000, _p2tr("b")),
                      (240, bytes.fromhex("51024e73"))])
    roll, _roll_txid = bg.roll_transaction(
        [(plan.txid_hex, 0)], [(2_000_000, _p2tr("successor")),
                               (240, bytes.fromhex("51024e73"))], 0)
    out = {
        "funding": (plan.raw, "funding_v2.FundingPlan.raw"),
        "cet": (cet, "buffered_coverage._raw_tx"),
        "initial_refund": (
            fv.expected_initial_refund(terms, plan.txid_hex, 0),
            "funding_v2.expected_initial_refund"),
        "roll": (roll, "buffered_guard.roll_transaction"),
        "cpfp_child": (child.raw, "funding_cpfp.CpfpChild.raw"),
        "cpfp_child_witnessed": (
            fc.assemble_child_witness(
                child.raw, [(b"\x30" * 70, b"\x02" + _h("txformat k"))]),
            "funding_cpfp.assemble_child_witness"),
        # A witnessed CET in the rehearsals' splice shape: marker,
        # flag, one stack.  Signature bytes are labels; no script
        # claim is made from them.
        "cet_witnessed": (
            cet[:4] + b"\x00\x01" + cet[4:-4]
            + b"\x02\x40" + b"\x11" * 64 + b"\x40" + b"\x22" * 64
            + cet[-4:],
            "rehearse witness splice shape, label signatures"),
    }
    for name, raw in rust_printed_cets().items():
        out[f"rust_{name}"] = (raw, "satd-vault bitcoin crate, "
                                    "pinned in coverage tests")
    return out


def bridge_vector():
    """The bridge emulation's own format: canonical JSON, not wire."""
    return chains.encode_tx(
        "lock", [(_h("txformat bridge coin").hex(), 0)],
        [{"sats": 1_000_000, "script": "vault", "commitment": None}])


# -------------------------------------------------------------- mutations

def mutations():
    """Name -> hostile or divergent bytes, built from a real vector."""
    _terms, plan = make_plan()
    raw = plan.raw                       # 2 inputs, legacy form
    first_input = raw[5:5 + 41]          # empty scriptSig inputs
    segwit = vectors()["cet_witnessed"][0]
    one_in = (lambda value, script=b"", version=2:
              version.to_bytes(4, "little") + b"\x01" + _h("txformat x")
              + (0).to_bytes(4, "little") + b"\x00" + b"\xff" * 4
              + b"\x01" + value.to_bytes(8, "little")
              + bytes([len(script)]) + script + (0).to_bytes(4, "little"))
    return {
        # Input count 2 in the long form: Bitcoin refuses it.
        "non_canonical_varint": raw[:4] + b"\xfd\x02\x00" + raw[5:],
        "non_canonical_varint_8byte":
            raw[:4] + b"\xff" + (2).to_bytes(8, "little") + raw[5:],
        "trailing_bytes": raw + b"\x00",
        "segwit_flag_2": segwit[:5] + b"\x02" + segwit[6:],
        "segwit_flag_0": segwit[:5] + b"\x00" + segwit[6:],
        "superfluous_witness":
            raw[:4] + b"\x00\x01" + raw[4:-4] + b"\x00\x00" + raw[-4:],
        "duplicate_inputs": raw[:5] + first_input + first_input
                            + raw[5 + 82:],
        "empty_transaction":
            (2).to_bytes(4, "little") + b"\x00\x00" + bytes(4),
        "no_outputs": raw[:5 + 82] + b"\x00" + bytes(4),
        "value_all_ones": one_in(2 ** 64 - 1),
        "value_over_supply": one_in(21_000_000 * 100_000_000 + 1),
        # Each output inside the supply, the sum outside it.
        "outputs_sum_over_supply":
            (2).to_bytes(4, "little") + b"\x01" + _h("txformat x")
            + bytes(4) + b"\x00" + b"\xff" * 4 + b"\x02"
            + (21_000_000 * 100_000_000).to_bytes(8, "little") + b"\x00"
            + (1).to_bytes(8, "little") + b"\x00" + bytes(4),
        "version_all_ones": (2 ** 32 - 1).to_bytes(4, "little") + raw[4:],
        "version_zero": bytes(4) + raw[4:],
        "coinbase": (1).to_bytes(4, "little") + b"\x01" + bytes(32)
                    + b"\xff" * 4 + b"\x04abcd" + b"\xff" * 4 + b"\x01"
                    + (5_000).to_bytes(8, "little") + b"\x00" + bytes(4),
        "truncated_script": (2).to_bytes(4, "little") + b"\x01"
                            + _h("txformat x") + bytes(4) + b"\x05ab",
        "giant_input_count": (2).to_bytes(4, "little") + b"\xff"
                             + (2 ** 64 - 1).to_bytes(8, "little")
                             + bytes(50),
        "giant_script_length": (2).to_bytes(4, "little") + b"\x01"
                               + _h("txformat x") + bytes(4) + b"\xff"
                               + (2 ** 63).to_bytes(8, "little"),
        "giant_output_count": raw[:5 + 82] + b"\xff"
                              + (2 ** 64 - 1).to_bytes(8, "little"),
        "giant_witness_count":
            segwit[:-4 - 1 - 65 - 65] + b"\xff"
            + (2 ** 64 - 1).to_bytes(8, "little") + bytes(4),
        # 150,000-byte output script: past the CLI's Phase 1 cap,
        # inside the tracker's block-weight cap, uncapped elsewhere.
        "oversize_150k": (2).to_bytes(4, "little") + b"\x01"
                         + _h("txformat x") + bytes(4) + b"\x00"
                         + b"\xff" * 4 + b"\x01"
                         + (1_000).to_bytes(8, "little") + b"\xfe"
                         + (150_000).to_bytes(4, "little")
                         + b"\x6a" * 150_000 + bytes(4),
    }


def verdict(parser, raw):
    """('ok', shape) or ('refused', 'TypeName: message'), never a crash
    hidden as a refusal: the exception type is part of the evidence."""
    try:
        return "ok", parser(raw)
    except Exception as exc:            # judged, not swallowed
        return "refused", f"{type(exc).__name__}: {exc}"


def timed(fn, raw, repeats=200):
    """Median-ish cost: best of ``repeats`` runs, milliseconds.

    Best-of, stated: the machine is shared and a mean would report
    the neighbours, not the parser.  Refusals are timed too -- a
    hostile input's cost is what it costs to refuse it.
    """
    best = None
    for _ in range(repeats):
        start = time.perf_counter()
        try:
            fn(raw)
        except Exception:
            pass
        took = (time.perf_counter() - start) * 1000
        best = took if best is None else min(best, took)
    return best

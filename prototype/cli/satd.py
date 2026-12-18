#!/usr/bin/env python3
"""SATD Phase 1 CLI lifecycle driver (PHASE1_PLAN.md WP4).

Commands: propose, fund, activate, accrue-stability-fee, settle,
roll, redeem, seed-fund, gap-default, cancel, status, broadcast,
signet-balance, signet-tip, signet-tx. signet-tx is the WP5
confirmation read, with --expect-payment for the WP1 test
payment (confirmation alone proves some tx confirmed, not that
the user paid the HP). Both pair reads refuse a duplicated
argument before any request: the same wallet or funding txid
named twice must not pass readiness or the confirmation wait
for the side that was never read. signet-tip is the WP5 chain-clock
read: the current Signet height and wall-clock time as one
cross-checked pair, the inputs the Rust refund-locktime
derivation is validated against (explicit --signet-source
public-api only; the local node sits at block 0, and a locktime
derived from that height is already past on the real chain, so
the refund would be spendable immediately). signet-balance is
the WP5 readiness read: both
wallets' confirmed spendable balance and UTXOs from the pinned
public Signet API (explicit --signet-source public-api only; the
local node cannot sync, so a node balance would read a stale
chain as empty), gated like every other public-API read, with an
optional --require-sats floor per address. It moves no ledger
state.
broadcast is the one command that touches the network as a writer
(WP5): it submits an already-signed raw Signet transaction through
the operator's explicit --signet-source, only when the raw hex
parses as a signed non-coinbase transaction whose computed txid
equals the operator's --expect-txid (the txid the Rust gates
verified), and only when that txid is not already known to the
source -- a known tx is reported, never silently rebroadcast
(RUNBOOK section 8). It moves no ledger state; fund/settle still
book only from read-back evidence.
gap-default is the WP6 failure
path: a `default` attestation below the DLC floor defaults the
vault, the BTC insurance fund pays the shortfall first, and the
remainder is a recorded haircut.
Each moves a vault through exactly the spec section 2 states; the
local ledger (ledger.py) is the rollup stub of spec section 9 and
never holds BTC.

Settlement verification follows the vault's recorded funding mode:
a Signet-funded vault settles/redeems/rolls/defaults only against a
broadcast CET read back from the node (`--cet-txid` required; the CET
must spend exactly the two funding outpoints and pay the user exactly
the CET payout at the user payout address, the HP at most its share
at the HP payout address, fee from the HP share). A fixture vault
records at most a `fixture-` CET id and never touches the node.

Funding verification has two modes, and they are never confused:
  --mode signet           confirmations AND the funding output
                          (address + amount + vout) are read back
                          from the chain (see --signet-source
                          below). The output must pay exactly the
                          collateral to the vault's bound funding
                          address, derived at propose time from the
                          two party keys; a confirmed tx paying
                          anywhere else is refused.
  --mode offline-fixture  no chain is involved; txids must start with
                          "fixture-". This exists so the lifecycle can
                          be exercised before faucet coins arrive. A
                          fixture run is NOT a Signet run and proves
                          nothing on-chain (that is WP5).

Signet evidence has two sources, chosen explicitly by the operator
(--signet-source, default node) and never silently substituted:
  node        the local Signet node (bitcoin-cli getrawtransaction /
              gettxout; needs the tx in a wallet or txindex, and a
              synced node for confirmations).
  public-api  the pinned public Signet APIs
              (blockstream.info, then mempool.space, both
              /signet/api Esplora bases; the second answers only
              when the first is transport-unreachable -- a
              definite HTTP answer refuses in place):
              /tx/<txid> for the transaction and its
              block height, /blocks/tip/height for confirmations,
              /tx/<txid>/outspend/<vout> for the unspent check. This
              is the only read-back that works on a machine whose
              node cannot sync (WP1_ENVIRONMENT.md section 5: the
              local node sits at block 0, so a real confirmed Signet
              tx is invisible to it -- premise check 2026-12-14).
              It is a third-party service, acceptable for the
              Phase 1 prototype only; the same evidence gates apply
              either way, and the ledger records the mode, not the
              source, so a public-api read can never pass as a node
              read in the docs -- the operator's command line is
              the record of which source was trusted.

Signet only. No mainnet, no token, no real funds.
"""
import argparse
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from decimal import (  # noqa: E402
    Decimal, InvalidOperation, Overflow as DecimalOverflow)

from ledger import Ledger, LedgerError, collateral_sats  # noqa: E402
import vault_address  # noqa: E402


def _print(obj):
    print(json.dumps(obj, indent=2, sort_keys=True))


def _canonical_int(text):
    """One integer argument in its one canonical spelling.

    Premise check 2026-12-14, reproduced before the fix:
    argparse type=int is Python int(), so `seed-fund --sats
    1_000` and `--sats` with Arabic-Indic digits both booked
    silently -- the amount a reviewer reads in the transcript
    could be spelled differently from the value booked, and
    the same applied to every price, fee, clock and floor
    argument. Canonical here is ASCII digits with an optional
    leading '-' (kept so the domain gates still refuse
    negatives by name), no leading zeros, no '-0', no plus
    sign, underscores, spaces or non-ASCII digits. Refusal is
    at parse time, before the ledger is loaded or any request
    is made. Duplicated in satd-oracle/attest.py: the two CLIs
    share no module and each runs standalone.
    """
    if not re.fullmatch(r"-?(?:0|[1-9][0-9]*)", text) \
            or text == "-0":
        raise argparse.ArgumentTypeError(
            "not a canonical integer (ASCII digits, optional "
            "leading '-', no leading zeros, plus sign, "
            "underscores or spaces)")
    if len(text) > 4300:
        # Past Python's int() digit limit the conversion itself
        # crashes; refuse by length instead. Shorter magnitudes
        # still reach the domain gates, which refuse by name.
        raise argparse.ArgumentTypeError(
            f"integer of {len(text)} digits is out of range")
    return int(text)


class _SingleUseAction(argparse.Action):
    """One option, given at most once.

    Premise check 2026-12-14, reproduced before the fix:
    argparse is last-wins, so `seed-fund --sats 100 --sats 700`
    booked 700 and `--sat 50` (an unambiguous abbreviation)
    booked too -- the command a reviewer reads in the
    transcript could name one amount, price, attestation file
    or oracle key first and silently act on another, the same
    ambiguity the duplicate-JSON-key gates refuse in evidence
    files. A repeated option now refuses at parse time, before
    the ledger is loaded or any key is read, and abbreviations
    are off (see _Parser), so every option has exactly one
    spelling and one value. Duplicated in the sibling CLI:
    the two share no module and each runs standalone.
    """

    def __call__(self, parser, namespace, values,
                 option_string=None):
        seen = getattr(namespace, "_seen_options", None)
        if seen is None:
            seen = set()
            namespace._seen_options = seen
        if self.dest in seen:
            parser.error(
                f"argument {option_string}: may be given only "
                "once (a repeat would silently override the "
                "first value)")
        seen.add(self.dest)
        setattr(namespace, self.dest,
                self.const if self.nargs == 0 else values)


class _Parser(argparse.ArgumentParser):
    """ArgumentParser with single-use, unabbreviated options."""

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def add_argument(self, *args, **kwargs):
        if args and args[0].startswith("-"):
            action = kwargs.get("action")
            if action is None:
                kwargs["action"] = _SingleUseAction
            elif action == "store_true":
                kwargs.update(action=_SingleUseAction, nargs=0,
                              const=True)
                kwargs.setdefault("default", False)
        return super().add_argument(*args, **kwargs)


def _strict_json_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise LedgerError(
                f"duplicate JSON key in evidence file: {key}")
        obj[key] = value
    return obj


def _reject_json_constant(name):
    raise LedgerError(
        f"non-JSON constant in evidence file: {name}")


def _finite_json_float(text):
    # parse_constant catches only the literal Infinity/NaN tokens;
    # a valid JSON number overflowing float (1e999) parses to inf
    # silently (premise check 2026-12-14, reproduced in the
    # evidence loader, the public-API parser and the node
    # read-back). Every JSON read in this CLI refuses it, matching
    # the oracle's exchange parser.
    value = float(text)
    if not math.isfinite(value):
        raise LedgerError(f"non-finite JSON number: {text}")
    return value


# An attestation or refund-evidence file is ~1 KB of JSON. The cap
# is three orders of magnitude above that, so no honest file is
# refused, and a hostile or corrupted one cannot make the CLI
# read unbounded input into memory before refusing it.
_MAX_EVIDENCE_BYTES = 1_000_000


def _load_json_object(path, what):
    """One evidence file as a JSON object, read strictly and
    boundedly, or refused as LedgerError.

    Premise check 2026-12-14: the loaders used plain json.load
    on the open file, so a deeply nested document crashed with
    RecursionError (not a ValueError, so it escaped the refusal
    handler as a traceback) and an arbitrarily large file was
    read whole into memory before any check ran (both
    reproduced). A rejected input is information the operator
    acts on (RUNBOOK section 8); a traceback is not."""
    try:
        with open(path, "rb") as f:
            raw = f.read(_MAX_EVIDENCE_BYTES + 1)
        if len(raw) > _MAX_EVIDENCE_BYTES:
            raise LedgerError(
                f"{what} file {path} exceeds "
                f"{_MAX_EVIDENCE_BYTES} bytes; refusing to read it")
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_strict_json_object,
            parse_constant=_reject_json_constant,
            parse_float=_finite_json_float)
    except LedgerError:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        raise LedgerError(
            f"cannot read {what} file {path}: {exc}") from None
    if not isinstance(data, dict):
        raise LedgerError(f"{what} file is not a JSON object")
    return data


def _load_attestation(path):
    """Read an attestation (or oracle evidence wrapper) strictly.

    Premise check 2026-12-13: plain json.load accepted duplicate
    keys last-wins, so a file showing one price to a reader and
    settling at another loaded silently; a non-object file
    crashed with AttributeError instead of a refusal. The oracle
    writer never emits duplicates or non-JSON constants."""
    data = _load_json_object(path, "attestation")
    # Accept a raw attestation or an oracle evidence wrapper:
    # `attest` nests it under "attestation", `attest-outcome`
    # (the WP5 settlement path: it burns the event nonce and
    # releases the CET scalar) under "price_attestation".
    # Premise check 2026-12-14: only the first key unwrapped, so
    # settle/roll/gap-default handed the whole outcome-evidence
    # wrapper to the ledger and refused it -- after the nonce
    # was burned and the CET broadcast, stranding the ledger
    # ACTIVE; a fresh attest at a moved price then mismatches
    # the confirmed split. Exactly one wrapper key may name the
    # attestation; both is ambiguous, and a null
    # price_attestation (crafted-price / re-released outcome
    # evidence carries no TWAP attestation) refuses cleanly.
    keys = [k for k in ("attestation", "price_attestation")
            if k in data]
    if len(keys) > 1:
        raise LedgerError(
            "evidence file carries both attestation and "
            "price_attestation; refusing an ambiguous attestation")
    attestation = data[keys[0]] if keys else data
    if not isinstance(attestation, dict):
        raise LedgerError("attestation is not a JSON object")
    return attestation


def _load_refund_evidence(path):
    """Refund evidence {confirmations, inputs, outputs} from a
    file, read strictly (duplicate keys / non-JSON constants
    refuse, never last-wins). Fixture vaults only: a Signet
    refund's evidence is read back from the node, so a file can
    never substitute for the broadcast transaction. The ledger
    checks the exact shape and split."""
    return _load_json_object(path, "refund evidence")


def _hex_arg(value, what):
    """Operator-supplied hex as bytes, or a clean refusal.

    Premise check 2026-12-14: bytes.fromhex on the pubkey
    arguments raised ValueError straight out of main(), so a
    mistyped --user-pubkey ended in a traceback instead of the
    "rejected:" line every ledger refusal gets (reproduced)."""
    try:
        return bytes.fromhex(value)
    except (TypeError, ValueError):
        raise LedgerError(f"{what} is not valid hex: {value!r}") \
            from None


def _bitcoin_cli(*args):
    cli = shutil.which("bitcoin-cli") or os.path.expanduser(
        "~/.local/bin/bitcoin-cli")
    try:
        return subprocess.run(
            [cli, "-signet", *args],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        # Premise check 2026-12-14: a missing bitcoin-cli or a
        # node that never answers raised FileNotFoundError /
        # TimeoutExpired out of the CLI as a traceback, in the
        # middle of the WP5 funding/settlement read-back
        # (reproduced). The node being unreachable is a refusal
        # the operator can act on, not a crash; no ledger
        # transition has run yet at any call site.
        raise LedgerError(
            f"Signet node unreachable via bitcoin-cli: {exc}"
        ) from None


def _node_json(proc, what):
    """bitcoin-cli stdout as a JSON object, or a clean refusal.

    Premise check 2026-12-14: non-JSON stdout raised
    JSONDecodeError and a JSON array raised AttributeError on
    .get() (both reproduced) -- the read-back trusted the
    shape of whatever answered on the RPC port. The parse is
    the strict one every other evidence read uses: duplicate
    keys refuse instead of last-wins (a tx answering
    confirmations 0 then 6 read as 6, reproduced), and
    non-finite numbers -- literal or float-overflow -- refuse
    instead of entering the funding/CET evidence."""
    try:
        data = json.loads(
            proc.stdout,
            object_pairs_hook=_strict_json_object,
            parse_constant=_reject_json_constant,
            parse_float=_finite_json_float)
    except LedgerError:
        raise
    except (ValueError, RecursionError):
        raise LedgerError(
            f"Signet node returned non-JSON {what}: "
            f"{proc.stdout.strip()[:200]!r}") from None
    if not isinstance(data, dict):
        raise LedgerError(
            f"Signet node returned a non-object {what}")
    return data


_TXID_TEXT = re.compile(r"[0-9a-f]{64}\Z")


def _require_txid(txid):
    """A Signet txid as exactly 64 lowercase hex, before it reaches
    bitcoin-cli or a URL path. Anything else (an uppercase id, a
    fixture id, a path fragment) is refused here, cleanly, instead
    of being interpolated into a request."""
    if not isinstance(txid, str) or not _TXID_TEXT.fullmatch(txid):
        raise LedgerError(
            f"signet txid must be 64 lowercase hex, not {txid!r}")
    return txid


def _require_distinct(values, what):
    """No value named twice in one multi-read command.

    Premise check 2026-12-14: the WP5 pair reads judged each
    argument independently, so naming the same wallet twice
    passed `signet-balance --require-sats` readiness with the
    other wallet never read, and naming the same funding txid
    twice passed the `signet-tx --require-confirmations 1`
    funding-pair wait with the other side's transaction never
    checked -- both reproduced. A pasted-twice argument is the
    operator error these gates exist to catch, so a duplicate
    refuses before any request, naming the repeated value."""
    seen = set()
    for value in values:
        if value in seen:
            raise LedgerError(
                f"{what} {value} is named twice; each argument "
                f"must be a distinct {what}, or the other side "
                f"of the pair is never read")
        seen.add(value)
    return values


# Public Signet API transport, gated like the oracle's exchange
# transport (satd-oracle/oracle.py, premise check 2026-12-14): the
# base URL is pinned, redirects are refused (a 30x to another host
# serving a plausible tx shape is a missing source, never followed
# evidence), the final URL must equal the requested one, and the
# body is read in chunks under one total deadline and a byte cap,
# so a slow-drip answer cannot hold the CLI open past its timeout.
# Live-checked 2026-12-14: /tx/<txid> and /tx/<txid>/outspend/0
# answer 200 application/json at the requested URL, and
# /blocks/tip/height answers 200 text/plain with the bare height.
# Two pinned Esplora bases, tried in order, blockstream.info
# first: mempool.space timed out repeatedly from this machine
# on 2026-12-14/15 (30 s read timeouts on tip and balance
# reads; per-request fallback behind it still cost 30 s per
# request, four requests for one balance pair) while
# blockstream.info answered the same Signet tip (335215,
# 2026-12-15) -- with the faucet coins confirmed that night,
# the single pinned base was the only thing between WP5 and
# its first on-chain step. The
# fallback engages ONLY when a base is transport-unreachable
# (no HTTP answer at all): an HTTP error, a redirect, a wrong
# content type or a malformed body is a definite answer from a
# pinned source and refuses without consulting the other base,
# so fallback can never mask inconsistent evidence. A broadcast
# POST that fails at transport may or may not have been
# received; resubmitting the identical signed transaction to
# the second pinned base is idempotent (same txid, already-known
# is an HTTP refusal, not a second transaction), and if every
# base fails at transport the outcome stays uncertain exactly
# as before.
_PUBLIC_API_BASES = (
    "https://blockstream.info/signet/api",
    "https://mempool.space/signet/api",
)
_PUBLIC_API_BASE = _PUBLIC_API_BASES[0]
_MAX_HTTP_BYTES = 5_000_000
_HTTP_CHUNK_BYTES = 65_536
_HTTP_TIMEOUT_SECONDS = 30


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_public_api(req, timeout):
    opener = urllib.request.build_opener(_NoRedirectHandler())
    return opener.open(req, timeout=timeout)


class _PublicApiHttpError(LedgerError):
    """The API answered with an HTTP error status: a definite
    refusal (for a broadcast POST, the tx was not accepted),
    as opposed to a transport failure where the outcome of a
    POST is unknown and must be checked by txid, not retried."""

    def __init__(self, message, code):
        super().__init__(message)
        self.code = code


class _PublicApiUnreachable(LedgerError):
    """No HTTP answer at all from this pinned base (timeout,
    connection failure): the one failure the fallback base may
    answer instead. Every definite answer refuses in place."""


def _public_api_request(path, content_type, data=None,
                        allow_not_found=False):
    """One pinned public-API answer as text, or a clean refusal.

    Bases are tried in order; only a transport-unreachable base
    falls through to the next pinned base. With allow_not_found,
    an HTTP 404 returns None instead of refusing -- the
    broadcast pre-check's "tx not known yet". Every other error
    still refuses."""
    unreachable = []
    for base in _PUBLIC_API_BASES:
        try:
            return _public_api_request_at(
                base, path, content_type, data=data,
                allow_not_found=allow_not_found)
        except _PublicApiUnreachable as exc:
            unreachable.append(str(exc))
    raise LedgerError(
        "public Signet API unreachable at every pinned base: "
        + "; ".join(unreachable))


def _public_api_request_at(base, path, content_type, data=None,
                           allow_not_found=False):
    url = base + path
    headers = {"User-Agent": "satd-cli/0.1"}
    if data is not None:
        headers["Content-Type"] = "text/plain"
    req = urllib.request.Request(url, data=data, headers=headers)
    deadline = time.monotonic() + _HTTP_TIMEOUT_SECONDS
    try:
        with _open_public_api(req, _HTTP_TIMEOUT_SECONDS) as resp:
            if resp.geturl() != url:
                raise LedgerError(
                    f"public Signet API answer came from "
                    f"{resp.geturl()!r}, not the pinned URL {url!r}")
            status = getattr(resp, "status", None)
            if status != 200:
                raise LedgerError(
                    f"public Signet API answer status {status!r} "
                    f"is not 200 for {url}")
            headers = getattr(resp, "headers", None)
            got = (headers.get_content_type()
                   if headers is not None else None)
            if got != content_type:
                raise LedgerError(
                    f"public Signet API answer content type {got!r} "
                    f"is not {content_type} for {url}")
            chunks = []
            total = 0
            read_chunk = getattr(resp, "read1", None) or resp.read
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise LedgerError(
                        f"public Signet API answer for {url} did "
                        f"not finish within "
                        f"{_HTTP_TIMEOUT_SECONDS} seconds")
                try:
                    resp.fp.raw._sock.settimeout(remaining)
                except (AttributeError, OSError):
                    pass
                chunk = read_chunk(_HTTP_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_HTTP_BYTES:
                    raise LedgerError(
                        f"public Signet API payload for {url} "
                        f"exceeds {_MAX_HTTP_BYTES} bytes")
                chunks.append(chunk)
    except LedgerError:
        raise
    except urllib.error.HTTPError as exc:
        if allow_not_found and exc.code == 404:
            return None
        # The error body carries the node's own rejection reason
        # for a broadcast POST (Esplora answers 400 with it as
        # text); keep a bounded, single-line excerpt so the
        # operator sees why, never an unbounded echo.
        detail = ""
        try:
            detail = " ".join(
                exc.read(1000).decode("utf-8", "replace").split())
        except (OSError, AttributeError):
            pass
        raise _PublicApiHttpError(
            f"public Signet API cannot report {url}: "
            f"HTTP {exc.code}" + (f": {detail}" if detail else ""),
            exc.code) from None
    except (OSError, urllib.error.URLError) as exc:
        raise _PublicApiUnreachable(
            f"public Signet API unreachable for {url}: {exc}"
        ) from None
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise LedgerError(
            f"public Signet API answer for {url} is not valid "
            f"UTF-8") from None


def _public_api_get(path, content_type):
    return _public_api_request(path, content_type)


def _public_api_get_json(path, allow_not_found=False):
    text = _public_api_request(
        path, "application/json",
        allow_not_found=allow_not_found)
    if text is None:
        return None
    data = _parse_public_json(text, path)
    if not isinstance(data, dict):
        raise LedgerError(
            f"public Signet API returned a non-object answer "
            f"for {path}")
    return data


def _public_api_get_json_list(path):
    text = _public_api_request(path, "application/json")
    data = _parse_public_json(text, path)
    if not isinstance(data, list):
        raise LedgerError(
            f"public Signet API returned a non-list answer "
            f"for {path}")
    return data


def _parse_public_json(text, path):
    try:
        return json.loads(
            text,
            object_pairs_hook=_strict_json_object,
            parse_constant=_reject_json_constant,
            parse_float=_finite_json_float)
    except LedgerError:
        raise
    except (ValueError, RecursionError) as exc:
        raise LedgerError(
            f"public Signet API returned malformed JSON for "
            f"{path}: {exc}") from None


def _public_tip_height():
    text = _public_api_get("/blocks/tip/height", "text/plain")
    stripped = text.strip()
    # Bound the digit count before int(): a height is at most
    # 10 digits (the height-locktime range ends at 500,000,000),
    # and an unbounded digit string crashes int() itself past
    # Python's 4300-digit conversion limit instead of refusing
    # (premise check 2026-12-14, reproduced with 5000 digits --
    # the same bound the oracle's exchange parsers already apply
    # to their plain-text numbers).
    if not re.fullmatch(r"[0-9]+", stripped) \
            or len(stripped.lstrip("0")) > 10:
        raise LedgerError(
            f"public Signet API reported malformed tip height "
            f"{text[:100]!r}")
    return int(stripped.lstrip("0") or "0")


def _sats_text(sats):
    """Integer satoshis as the exact BTC decimal string the node
    shape carries, so _value_sats reads both sources identically."""
    return f"{sats // 100_000_000}.{sats % 100_000_000:08d}"


def _public_tx(txid):
    """One tx from the public API, in the node's tx shape
    {txid, confirmations, vin, vout}, or a clean refusal.

    The answer must name the requested txid, confirmations are
    derived from the reported block height against the tip (an
    unconfirmed tx is 0; a block height above the tip is an
    inconsistent source and refuses), output values are integer
    satoshis exactly as reported, and an output with no address
    (OP_RETURN) carries None, which no evidence gate accepts as a
    payout or a lock."""
    data = _public_api_get_json(f"/tx/{txid}")
    if data.get("txid") != txid:
        raise LedgerError(
            f"public Signet API answered tx "
            f"{data.get('txid')!r} for requested tx {txid}")
    vin = data.get("vin")
    vout = data.get("vout")
    if not isinstance(vin, list) or not all(
            isinstance(e, dict) for e in vin) \
            or not isinstance(vout, list) or not all(
                isinstance(e, dict) for e in vout):
        raise LedgerError(
            f"public Signet API reported malformed vin/vout "
            f"for tx {txid}")
    status = data.get("status")
    if not isinstance(status, dict) \
            or not isinstance(status.get("confirmed"), bool):
        raise LedgerError(
            f"public Signet API reported malformed status "
            f"for tx {txid}")
    if status["confirmed"]:
        block_height = status.get("block_height")
        if type(block_height) is not int or block_height < 0:
            raise LedgerError(
                f"public Signet API reported malformed block "
                f"height for tx {txid}: {block_height!r}")
        block_time = status.get("block_time")
        if type(block_time) is not int or block_time <= 0:
            raise LedgerError(
                f"public Signet API reported malformed block "
                f"time for tx {txid}: {block_time!r}")
        tip = _public_tip_height()
        confirmations = tip - block_height + 1
        if confirmations < 1:
            raise LedgerError(
                f"public Signet API places tx {txid} at height "
                f"{block_height}, above its own tip {tip}; "
                f"refusing inconsistent evidence")
    else:
        confirmations = 0
        block_time = None
    inputs = []
    for entry in vin:
        in_txid = entry.get("txid")
        in_vout = entry.get("vout")
        if in_txid is not None and not (
                isinstance(in_txid, str)
                and _TXID_TEXT.fullmatch(in_txid)):
            raise LedgerError(
                f"public Signet API reported malformed input "
                f"txid for tx {txid}: {in_txid!r}")
        if in_vout is not None and (
                type(in_vout) is not int or in_vout < 0):
            raise LedgerError(
                f"public Signet API reported malformed input "
                f"vout for tx {txid}: {in_vout!r}")
        inputs.append({"txid": in_txid, "vout": in_vout})
    outputs = []
    for n, entry in enumerate(vout):
        sats = entry.get("value")
        if type(sats) is not int or sats < 0:
            raise LedgerError(
                f"public Signet API reported malformed value "
                f"for tx {txid} output {n}: {sats!r}")
        address = entry.get("scriptpubkey_address")
        if address is not None and not isinstance(address, str):
            raise LedgerError(
                f"public Signet API reported malformed address "
                f"for tx {txid} output {n}: {address!r}")
        outputs.append({
            "n": n, "value": _sats_text(sats),
            "scriptPubKey": {"address": address}})
    return {"txid": txid, "confirmations": confirmations,
            "blocktime": block_time,
            "vin": inputs, "vout": outputs}


def _public_tx_out(txid, vout):
    """The unspent output at txid:vout per the public API, or
    None when spent. The outspend answer decides spentness
    (mempool spends included, like gettxout); the output itself
    is read from the tx, which is immutable."""
    data = _public_api_get_json(f"/tx/{txid}/outspend/{vout}")
    spent = data.get("spent")
    if not isinstance(spent, bool):
        raise LedgerError(
            f"public Signet API reported malformed outspend "
            f"for {txid}:{vout}: {spent!r}")
    if spent:
        return None
    tx = _public_tx(txid)
    outputs = tx["vout"]
    if vout >= len(outputs):
        return None
    # Carry the tx-level confirmations in the gettxout shape the
    # node source returns: discarding them let an unconfirmed (or
    # reorged-out) funding output read as a live confirmed lock
    # (premise check 2026-12-14).
    return {**outputs[vout], "confirmations": tx["confirmations"]}


_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _require_signet_address(address):
    """A Signet segwit address (tb1q.../tb1p...), checksum-verified,
    before it reaches a URL path. Premise check 2026-12-14: WP5
    step 1 -- confirm both wallets actually hold Signet coins,
    verified on-chain, not assumed -- had no tool, only a manual
    curl in WP1_ENVIRONMENT.md whose answer nothing checked; a
    mistyped or mainnet address would read back a plausible zero
    (or a stranger's balance) and the run would start, or stall,
    on that. Mainnet (bc), regtest (bcrt) and every other hrp
    refuse here, as do a bad checksum, mixed case, a witness
    version/encoding mismatch (v0 is bech32, v1 is bech32m), and
    a program length no Phase 1 wallet uses."""
    if not isinstance(address, str) or address != address.lower() \
            or len(address) > 90:
        raise LedgerError(
            f"signet address must be lowercase bech32, "
            f"not {address!r}")
    hrp, sep, data_text = address.rpartition("1")
    if not sep or not hrp or len(data_text) < 6:
        raise LedgerError(f"malformed signet address {address!r}")
    if hrp != "tb":
        raise LedgerError(
            f"address hrp {hrp!r} refused: Phase 1 reads Signet "
            f"('tb') only, never mainnet or regtest")
    try:
        data = [_BECH32_CHARSET.index(c) for c in data_text]
    except ValueError:
        raise LedgerError(
            f"malformed signet address {address!r}") from None
    hrp_expanded = [ord(c) >> 5 for c in hrp] + [0] + \
        [ord(c) & 31 for c in hrp]
    polymod = vault_address._bech32_polymod(hrp_expanded + data)
    version = data[0]
    if version == 0:
        encoding_ok = polymod == 1
    elif version == 1:
        encoding_ok = polymod == 0x2BC830A3
    else:
        encoding_ok = False
    if not encoding_ok:
        raise LedgerError(
            f"signet address {address!r} fails its checksum or "
            f"witness-version encoding (v0 bech32, v1 bech32m)")
    # Strict 5->8 bit conversion: leftover bits must be fewer
    # than 5 and zero, or the program is not the one checksummed.
    program = []
    acc = bits = 0
    for value in data[1:-6]:
        acc = (acc << 5) | value
        bits += 5
        while bits >= 8:
            bits -= 8
            program.append((acc >> bits) & 0xFF)
    if bits >= 5 or (acc << (8 - bits)) & 0xFF:
        raise LedgerError(
            f"signet address {address!r} has non-canonical "
            f"witness-program padding")
    if (version == 0 and len(program) not in (20, 32)) or \
            (version == 1 and len(program) != 32):
        raise LedgerError(
            f"signet address {address!r} witness program is "
            f"{len(program)} bytes; Phase 1 wallets are P2WPKH "
            f"(20), P2WSH (32) or P2TR (32)")
    return address


def _address_stats(data, field, address):
    stats = data.get(field)
    if not isinstance(stats, dict):
        raise LedgerError(
            f"public Signet API reported malformed {field} "
            f"for address {address}")
    sums = {}
    for key in ("funded_txo_sum", "spent_txo_sum"):
        value = stats.get(key)
        if type(value) is not int or value < 0 \
                or value > _MAX_MONEY_SATS:
            raise LedgerError(
                f"public Signet API reported malformed {field} "
                f"{key} for address {address}: {value!r}")
        sums[key] = value
    return sums["funded_txo_sum"] - sums["spent_txo_sum"]


def _signet_balance(address):
    """One Signet address's balance and UTXOs from the pinned
    public API, cross-checked, or a clean refusal.

    The address answer must name the requested address; the chain
    net cannot be negative; the UTXO list must sum exactly to
    chain + mempool net (a source answering one without the
    other is inconsistent evidence, not a balance); duplicate
    outpoints refuse. confirmed_utxo_sats -- confirmed UTXOs not
    already spent in the mempool -- is the spendable figure WP5
    readiness is judged on, since a funding transaction built
    on a mempool-spent or unconfirmed output is not the lock
    the exit set was co-signed against. Live-checked
    2026-12-14: both WP5 wallets read 0/0, and a funded Signet
    address whose whole balance was spent in the mempool
    cross-checked exactly (chain net positive, mempool net its
    negation, no UTXOs). The API refuses an address with over
    500 UTXOs (HTTP 400, live-checked); that is a clean refusal
    here, never a partial balance -- a Phase 1 wallet holding
    faucet coins is nowhere near it."""
    _require_signet_address(address)
    data = _public_api_get_json(f"/address/{address}")
    if data.get("address") != address:
        raise LedgerError(
            f"public Signet API answered address "
            f"{data.get('address')!r} for requested address "
            f"{address}")
    chain_sats = _address_stats(data, "chain_stats", address)
    if chain_sats < 0:
        raise LedgerError(
            f"public Signet API reports a negative confirmed "
            f"balance ({chain_sats} sats) for {address}; "
            f"refusing inconsistent evidence")
    mempool_sats = _address_stats(data, "mempool_stats", address)
    total_sats = chain_sats + mempool_sats
    if total_sats < 0:
        raise LedgerError(
            f"public Signet API reports a negative total "
            f"balance ({total_sats} sats) for {address}; "
            f"refusing inconsistent evidence")
    raw_utxos = _public_api_get_json_list(
        f"/address/{address}/utxo")
    utxos = []
    seen = set()
    for entry in raw_utxos:
        if not isinstance(entry, dict):
            raise LedgerError(
                f"public Signet API reported a malformed UTXO "
                f"for address {address}: {entry!r}")
        txid = entry.get("txid")
        vout = entry.get("vout")
        sats = entry.get("value")
        status = entry.get("status")
        if not isinstance(txid, str) \
                or not _TXID_TEXT.fullmatch(txid) \
                or type(vout) is not int or vout < 0 \
                or type(sats) is not int or sats < 0 \
                or sats > _MAX_MONEY_SATS \
                or not isinstance(status, dict) \
                or not isinstance(status.get("confirmed"), bool):
            raise LedgerError(
                f"public Signet API reported a malformed UTXO "
                f"for address {address}: {entry!r}")
        if (txid, vout) in seen:
            raise LedgerError(
                f"public Signet API listed UTXO {txid}:{vout} "
                f"twice for address {address}; refusing "
                f"inconsistent evidence")
        seen.add((txid, vout))
        utxos.append({"txid": txid, "vout": vout, "sats": sats,
                      "confirmed": status["confirmed"]})
    utxo_sats = sum(u["sats"] for u in utxos)
    if utxo_sats != total_sats:
        raise LedgerError(
            f"public Signet API UTXOs for {address} sum to "
            f"{utxo_sats} sats, not the reported balance "
            f"{total_sats} sats; refusing inconsistent evidence")
    return {
        "address": address,
        "chain_sats": chain_sats,
        "mempool_sats": mempool_sats,
        "total_sats": total_sats,
        "confirmed_utxo_sats": sum(
            u["sats"] for u in utxos if u["confirmed"]),
        "utxos": utxos,
        "source": "public-api",
    }


# A tip block older than this is a stale source, not a chain
# clock: Signet targets a block every 10 minutes, so two days is
# ~288 missed blocks. A stale height paired with a fresh `now`
# derives a refund locktime the real chain has already passed.
_MAX_TIP_AGE_SECONDS = 2 * 24 * 3600
# Consensus allows a block timestamp at most 2 hours ahead of
# network-adjusted time; anything further is not this chain now.
_MAX_TIP_FUTURE_SECONDS = 2 * 3600


def _signet_tip(now=None):
    """The Signet chain clock {height, hash, block_timestamp,
    mediantime, now} from the pinned public API, cross-checked,
    or a clean refusal.

    Premise check 2026-12-14: WP5 setup derives the refund
    locktime from (current_height, now) -- VaultTerms::
    refund_locktime_height -- and every Rust sign/verify gate
    validates the locktime against the current_height it is
    handed, so a wrong height defeats the gates instead of
    tripping them. The runbook said "derive from the current
    Signet height" with no tool to read it: a manual curl
    nothing checked, or worse the local node's height (block 0
    on this machine, WP1_ENVIRONMENT.md section 5), from which
    the derived locktime is already past on the real chain and
    the joint refund is spendable the moment funding confirms --
    either side unwinds instead of settling. This read pairs
    the height with the wall clock sampled before the requests,
    and cross-checks three answers against each other: the tip
    height, the tip hash, and that hash's block (which must name
    the hash and the same height, with a fresh, not-future
    timestamp); the height is re-read last, so a block arriving
    mid-read refuses for a rerun instead of pairing a height
    with a `now` from before it existed. Live-checked
    2026-12-14: height 335111, block timestamp 143 s before
    `now`."""
    if now is None:
        now = int(time.time())
    if type(now) is not int or now <= 0:
        raise LedgerError(f"chain-clock now must be a positive "
                          f"integer, not {now!r}")
    height = _public_tip_height()
    block_hash = _public_api_get(
        "/blocks/tip/hash", "text/plain").strip()
    if not _TXID_TEXT.fullmatch(block_hash):
        raise LedgerError(
            f"public Signet API reported malformed tip hash "
            f"{block_hash[:100]!r}")
    block = _public_api_get_json(f"/block/{block_hash}")
    if block.get("id") != block_hash:
        raise LedgerError(
            f"public Signet API answered block "
            f"{block.get('id')!r} for requested tip hash "
            f"{block_hash}")
    block_height = block.get("height")
    if type(block_height) is not int \
            or block_height != height:
        raise LedgerError(
            f"public Signet API tip height {height} does not "
            f"match tip block {block_hash} at height "
            f"{block_height!r}; refusing inconsistent evidence")
    if not 0 < height < 500_000_000:
        raise LedgerError(
            f"public Signet API tip height {height} is outside "
            f"the height-locktime range; refusing it as a chain "
            f"clock")
    times = {}
    for field in ("timestamp", "mediantime"):
        value = block.get(field)
        if type(value) is not int or value <= 0 \
                or value > now + _MAX_TIP_FUTURE_SECONDS:
            raise LedgerError(
                f"public Signet API tip block {field} "
                f"{value!r} is not a plausible chain time at "
                f"now {now}; refusing inconsistent evidence")
        times[field] = value
    if times["timestamp"] < now - _MAX_TIP_AGE_SECONDS:
        raise LedgerError(
            f"public Signet API tip block timestamp "
            f"{times['timestamp']} is over "
            f"{_MAX_TIP_AGE_SECONDS} seconds before now {now}; "
            f"a stale tip is not a chain clock")
    if _public_tip_height() != height:
        raise LedgerError(
            f"Signet tip moved past height {height} during the "
            f"read; rerun for a height paired with a fresh now")
    return {
        "height": height,
        "hash": block_hash,
        "block_timestamp": times["timestamp"],
        "mediantime": times["mediantime"],
        "now": now,
        "source": "public-api",
    }


def _parse_expect_payment(text):
    """`FROM:TO:MIN_SATS` as a validated payment expectation.

    Premise check 2026-12-14: WP5 step 1 books the WP1 test
    payment from a `signet-tx --require-confirmations 1` read,
    but that read proved only that *some* transaction confirmed
    -- reproduced with a coinbase paying a stranger, which
    passes the confirmation gate exactly as the user -> HP
    payment would. The funding pair and the CET are safe (fund
    and settle re-verify their outputs), but the test payment
    has no ledger booking behind it, so a wrong txid pasted
    into the runbook table would record WP1 acceptance that
    never happened. --expect-payment closes that: the one tx
    named must be a plain payment from the user address to the
    HP address of at least MIN_SATS. Both addresses are
    checksum-verified Signet addresses and must differ; the
    floor is a positive satoshi count within the money supply.
    """
    parts = text.split(":") if isinstance(text, str) else []
    if len(parts) != 3:
        raise LedgerError(
            "--expect-payment must be FROM:TO:MIN_SATS "
            "(Signet addresses and a satoshi floor), "
            f"not {text!r}")
    from_address = _require_signet_address(parts[0])
    to_address = _require_signet_address(parts[1])
    if from_address == to_address:
        raise LedgerError(
            "--expect-payment sender and recipient must differ; "
            "a self-payment proves no user -> HP transfer")
    if not re.fullmatch(r"0|[1-9][0-9]*", parts[2]):
        raise LedgerError(
            "--expect-payment MIN_SATS must be a positive "
            "integer satoshi count in canonical spelling "
            f"(no leading zeros), not {parts[2][:100]!r}")
    # Bound the digit count before int(): the money supply is
    # 16 digits, and a longer floor crashed int() itself past
    # Python's 4300-digit conversion limit instead of refusing
    # (premise check 2026-12-14, reproduced).
    if len(parts[2].lstrip("0")) > 16:
        raise LedgerError(
            "--expect-payment MIN_SATS must be between 1 and "
            "the money supply, not a "
            f"{len(parts[2].lstrip('0'))}-digit count")
    min_sats = int(parts[2].lstrip("0") or "0")
    if min_sats <= 0 or min_sats > 21_000_000 * 100_000_000:
        raise LedgerError(
            "--expect-payment MIN_SATS must be between 1 and "
            f"the money supply, not {min_sats}")
    return (from_address, to_address, min_sats)


def _payment_evidence(data, txid, fee_sats, expect_payment):
    """Whether one known tx is the expected plain payment.

    Verified only when every input spends the sender address
    (a coinbase, a co-funded input, or an input with no address
    proves no user -> HP transfer), every output pays the
    recipient or returns change to the sender (a third-party or
    unaddressed output is not a plain payment), the recipient
    total reaches the floor, and inputs - outputs reproduces
    the reported fee exactly -- an answer whose own arithmetic
    disagrees refuses as inconsistent evidence, like every
    other public-API read. A well-formed tx that simply is not
    the payment reports verified False with the reasons, so the
    CLI prints the status and then refuses naming them.
    """
    from_address, to_address, min_sats = expect_payment
    vin = data.get("vin")
    vout = data.get("vout")
    if not isinstance(vin, list) or not vin or not all(
            isinstance(e, dict) for e in vin) \
            or not isinstance(vout, list) or not vout or not all(
                isinstance(e, dict) for e in vout):
        raise LedgerError(
            f"public Signet API reported malformed vin/vout "
            f"for tx {txid}; cannot verify the expected payment")
    reasons = []
    input_sats = 0
    coinbase = False
    for n, entry in enumerate(vin):
        is_coinbase = entry.get("is_coinbase", False)
        if not isinstance(is_coinbase, bool):
            raise LedgerError(
                f"public Signet API reported malformed "
                f"is_coinbase for tx {txid} input {n}: "
                f"{is_coinbase!r}")
        if is_coinbase:
            coinbase = True
            reasons.append(
                "tx is a coinbase, not a payment from "
                f"{from_address}")
            continue
        prevout = entry.get("prevout")
        if not isinstance(prevout, dict):
            raise LedgerError(
                f"public Signet API reported no prevout for "
                f"tx {txid} input {n}; cannot verify the "
                f"expected payment")
        value = prevout.get("value")
        address = prevout.get("scriptpubkey_address")
        if type(value) is not int or value <= 0 \
                or value > 21_000_000 * 100_000_000 \
                or (address is not None
                    and not isinstance(address, str)):
            raise LedgerError(
                f"public Signet API reported malformed prevout "
                f"for tx {txid} input {n}: value {value!r}, "
                f"address {address!r}")
        input_sats += value
        if address != from_address:
            reasons.append(
                f"input {n} spends {address!r}, not the "
                f"expected sender {from_address}")
    paid_sats = 0
    change_sats = 0
    output_sats = 0
    for n, entry in enumerate(vout):
        value = entry.get("value")
        address = entry.get("scriptpubkey_address")
        if type(value) is not int or value < 0 \
                or value > 21_000_000 * 100_000_000 \
                or (address is not None
                    and not isinstance(address, str)):
            raise LedgerError(
                f"public Signet API reported malformed output "
                f"for tx {txid} output {n}: value {value!r}, "
                f"address {address!r}")
        output_sats += value
        if address == to_address:
            paid_sats += value
        elif address == from_address:
            change_sats += value
        else:
            reasons.append(
                f"output {n} pays {address!r}, neither the "
                f"expected recipient {to_address} nor sender "
                f"change")
    if not coinbase and input_sats - output_sats != fee_sats:
        raise LedgerError(
            f"public Signet API arithmetic for tx {txid} does "
            f"not reproduce its fee: inputs {input_sats} - "
            f"outputs {output_sats} != fee {fee_sats}; "
            f"refusing inconsistent evidence")
    if paid_sats < min_sats:
        reasons.append(
            f"recipient {to_address} receives {paid_sats} "
            f"sats, short of the required {min_sats}")
    return {
        "from_address": from_address,
        "to_address": to_address,
        "min_sats": min_sats,
        "paid_sats": paid_sats,
        "input_sats": input_sats,
        "change_sats": change_sats,
        "verified": not reasons,
        "reason": "; ".join(reasons) if reasons else None,
    }


def _signet_tx_status(txid, expect_payment=None):
    """One tx's confirmation state from the pinned public API,
    cross-checked, or a clean refusal.

    Premise check 2026-12-14: after `broadcast`, WP5 says "wait
    for >= 1 confirmation" (funding pair, CET, WP1 test payment)
    but no tool read that state -- a manual curl, or retrying
    `fund`/`settle` until the evidence gate stops refusing.
    Neither distinguishes the three states the operator must
    tell apart: confirmed, in the mempool at 0 confirmations,
    and not known to the API at all (never broadcast, dropped
    for a low fee, or a wrong txid pasted) -- the last waits
    forever if read as the second. This read reports all three
    (`known` / `confirmed` / `confirmations`), derives
    confirmations from the block height against the tip, and
    cross-checks a confirmed tx's block hash, height, and time
    against that block's own record; an unconfirmed answer
    carrying block fields, a block above the tip, or a block
    record that disagrees refuses as inconsistent evidence.
    Fee and vsize ride along so a stuck mempool tx shows its
    fee rate instead of just its age. Live-checked 2026-12-14:
    tip block 335113's coinbase at 1 confirmation with its
    block record agreeing, an all-zero txid reported unknown.
    """
    _require_txid(txid)
    if expect_payment is not None:
        # Re-validate even a tuple built by a caller: the
        # addresses reach the evidence comparison, and a
        # mainnet or self-payment expectation must refuse
        # before any request, exactly as the CLI parse does.
        if not isinstance(expect_payment, (tuple, list)) \
                or len(expect_payment) != 3:
            raise LedgerError(
                "expect_payment must be a "
                "(from_address, to_address, min_sats) tuple")
        expect_payment = _parse_expect_payment(
            ":".join(str(part) for part in expect_payment))
    data = _public_api_get_json(f"/tx/{txid}",
                                allow_not_found=True)
    tip_height = _public_tip_height()
    if data is None:
        result = {"txid": txid, "known": False,
                  "confirmed": False, "confirmations": 0,
                  "block_height": None, "block_hash": None,
                  "block_time": None, "fee_sats": None,
                  "vsize": None, "tip_height": tip_height,
                  "source": "public-api"}
        if expect_payment is not None:
            from_address, to_address, min_sats = expect_payment
            result["payment"] = {
                "from_address": from_address,
                "to_address": to_address,
                "min_sats": min_sats, "paid_sats": 0,
                "input_sats": 0, "change_sats": 0,
                "verified": False,
                "reason": "tx is not known to the public "
                          "Signet API, so no payment is proven",
            }
        return result
    if data.get("txid") != txid:
        raise LedgerError(
            f"public Signet API answered tx "
            f"{data.get('txid')!r} for requested tx {txid}")
    fee = data.get("fee")
    weight = data.get("weight")
    if type(fee) is not int or fee < 0 \
            or type(weight) is not int or weight <= 0:
        raise LedgerError(
            f"public Signet API reported malformed fee/weight "
            f"for tx {txid}: fee {fee!r}, weight {weight!r}")
    status = data.get("status")
    if not isinstance(status, dict) \
            or not isinstance(status.get("confirmed"), bool):
        raise LedgerError(
            f"public Signet API reported malformed status "
            f"for tx {txid}")
    result = {"txid": txid, "known": True,
              "confirmed": status["confirmed"],
              "confirmations": 0, "block_height": None,
              "block_hash": None, "block_time": None,
              "fee_sats": fee, "vsize": (weight + 3) // 4,
              "tip_height": tip_height, "source": "public-api"}
    if expect_payment is not None:
        result["payment"] = _payment_evidence(
            data, txid, fee, expect_payment)
    if not status["confirmed"]:
        if any(status.get(field) is not None for field in
               ("block_height", "block_hash", "block_time")):
            raise LedgerError(
                f"public Signet API reports tx {txid} "
                f"unconfirmed but carrying block fields; "
                f"refusing inconsistent evidence")
        return result
    block_height = status.get("block_height")
    block_hash = status.get("block_hash")
    block_time = status.get("block_time")
    if type(block_height) is not int or block_height < 0 \
            or not isinstance(block_hash, str) \
            or not _TXID_TEXT.fullmatch(block_hash) \
            or type(block_time) is not int or block_time <= 0:
        raise LedgerError(
            f"public Signet API reported malformed block "
            f"fields for confirmed tx {txid}: height "
            f"{block_height!r}, hash {block_hash!r}, time "
            f"{block_time!r}")
    if block_height > tip_height:
        raise LedgerError(
            f"public Signet API places tx {txid} at height "
            f"{block_height}, above its own tip {tip_height}; "
            f"refusing inconsistent evidence")
    block = _public_api_get_json(f"/block/{block_hash}")
    if block.get("id") != block_hash \
            or block.get("height") != block_height \
            or block.get("timestamp") != block_time:
        raise LedgerError(
            f"public Signet API block record for "
            f"{block_hash} (height {block.get('height')!r}, "
            f"timestamp {block.get('timestamp')!r}) does not "
            f"match tx {txid}'s status (height "
            f"{block_height}, time {block_time}); refusing "
            f"inconsistent evidence")
    result.update({
        "confirmations": tip_height - block_height + 1,
        "block_height": block_height,
        "block_hash": block_hash,
        "block_time": block_time,
    })
    return result


def _signet_tx(txid, source="node"):
    _require_txid(txid)
    if source == "public-api":
        return _public_tx(txid)
    proc = _bitcoin_cli("getrawtransaction", txid, "true")
    if proc.returncode != 0:
        raise LedgerError(
            f"Signet node cannot report tx {txid}: "
            f"{proc.stderr.strip() or proc.stdout.strip()}")
    tx = _node_json(proc, f"tx {txid}")
    if tx.get("txid") != txid:
        raise LedgerError(
            f"Signet node answered tx {tx.get('txid')!r} for "
            f"requested tx {txid}")
    return tx


def _signet_tx_out(txid, vout, source="node"):
    """The unspent output {value, scriptPubKey, confirmations} at
    txid:vout, or None when it is spent (or never existed).

    `gettxout` with mempool inclusion: an output a mempool CET or
    refund already spends reads as spent here, before it confirms.
    `getrawtransaction` alone cannot tell a live lock from a spent
    one -- it reports the funding transaction identically either
    way (premise check 2026-12-13). The public-api source reads
    the same fact from /outspend."""
    _require_txid(txid)
    if type(vout) is not int or vout < 0:
        raise LedgerError(
            f"output index must be a non-negative integer, "
            f"not {vout!r}")
    if source == "public-api":
        return _public_tx_out(txid, vout)
    proc = _bitcoin_cli("gettxout", txid, str(vout), "true")
    if proc.returncode != 0:
        raise LedgerError(
            f"Signet node cannot report output {txid}:{vout}: "
            f"{proc.stderr.strip() or proc.stdout.strip()}")
    if not proc.stdout.strip():
        return None
    return _node_json(proc, f"output {txid}:{vout}")


# A WP5 funding/CET/refund tx is ~212 vB signed; the cap is three
# orders of magnitude above that, so no honest Phase 1 tx is
# refused and a pasted blob cannot make the parser chew memory.
_MAX_RAW_TX_BYTES = 100_000
_MAX_MONEY_SATS = 21_000_000 * 100_000_000


def _raw_tx_txid(raw_hex, anchor_input=None):
    """The txid of a signed raw transaction, or a clean refusal.

    Premise check 2026-12-14: WP5's broadcast step had no tool --
    the runbook said "broadcast both funding transactions" and
    "broadcast the CET" with read-back gates for afterwards, but
    the submission itself was a manual curl/bitcoin-cli paste
    with nothing checking that the pasted hex is the transaction
    the Rust gates verified. A wrong paste (the other side's
    funding tx, a stale CET, an unsigned draft) would broadcast
    first and be discovered by the evidence gates only after it
    confirmed. This parser is the pre-broadcast half: strict
    wire-format parse (canonical varints, no trailing bytes,
    bounded counts), non-coinbase, no duplicated input outpoint
    (consensus-invalid: the same coin cannot be spent twice in
    one tx, and a two-input CET pasted with one side's outpoint
    twice is exactly that shape), a version the network relays
    (1..3; version 0 and negative versions are refused here,
    not after the attest step has burned the oracle nonce), no
    superfluous witness serialization (BIP 144: marker/flag
    with every witness empty is non-canonical and unrelayable,
    even when scriptSigs carry the authorization), every input
    carrying authorization material (scriptSig or witness --
    an unsigned draft refuses here, not at the network), output
    values
    within the money supply, and the txid computed from the
    stripped serialization exactly as the network computes it.
    It does not verify signatures or scripts: that is the Rust
    gates' job, and --expect-txid binds this hex to the txid
    those gates returned."""
    if not isinstance(raw_hex, str) or not re.fullmatch(
            r"[0-9a-fA-F]+", raw_hex) or len(raw_hex) % 2:
        raise LedgerError("raw transaction must be even-length hex")
    raw = bytes.fromhex(raw_hex)
    if len(raw) > _MAX_RAW_TX_BYTES:
        raise LedgerError(
            f"raw transaction is {len(raw)} bytes, over the "
            f"{_MAX_RAW_TX_BYTES}-byte Phase 1 cap")
    pos = 0

    def take(n, what):
        nonlocal pos
        if pos + n > len(raw):
            raise LedgerError(
                f"raw transaction ends inside {what}")
        chunk = raw[pos:pos + n]
        pos += n
        return chunk

    def varint(what):
        first = take(1, what)[0]
        if first < 0xFD:
            return first
        size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
        value = int.from_bytes(take(size, what), "little")
        floor = {2: 0xFD, 4: 0x1_0000, 8: 0x1_0000_0000}[size]
        if value < floor:
            raise LedgerError(
                f"raw transaction has a non-canonical varint "
                f"for {what}")
        return value

    def varbytes(what):
        return take(varint(what), what)

    version = take(4, "version")
    version_number = int.from_bytes(version, "little", signed=True)
    if not 1 <= version_number <= 3:
        raise LedgerError(
            f"raw transaction version {version_number} is "
            "outside 1..3; no Phase 1 funding/CET/refund tx "
            "carries it and the network will not relay it")
    segwit = False
    if raw[pos:pos + 1] == b"\x00":
        # SegWit marker; the flag must be exactly 0x01. A legacy
        # tx cannot start its input count with 0x00 either (zero
        # inputs), so this branch is unambiguous.
        take(1, "segwit marker")
        if take(1, "segwit flag") != b"\x01":
            raise LedgerError(
                "raw transaction has an unknown segwit flag")
        segwit = True
    body_start = pos
    n_in = varint("input count")
    if n_in == 0 or n_in > (len(raw) - pos) // 41 + 1:
        raise LedgerError(
            f"raw transaction input count {n_in} is impossible "
            f"for {len(raw)} bytes")
    script_sigs = []
    outpoints = set()
    for i in range(n_in):
        prev_txid = take(32, f"input {i} prev txid")
        prev_vout = int.from_bytes(
            take(4, f"input {i} prev vout"), "little")
        if prev_txid == b"\x00" * 32 or prev_vout == 0xFFFF_FFFF:
            raise LedgerError(
                "raw transaction is a coinbase; Phase 1 "
                "broadcasts funding/CET/refund txs only")
        if (prev_txid, prev_vout) in outpoints:
            raise LedgerError(
                f"raw transaction spends outpoint "
                f"{prev_txid[::-1].hex()}:{prev_vout} twice "
                f"(input {i}); a duplicated input is "
                "consensus-invalid and no node relays it")
        outpoints.add((prev_txid, prev_vout))
        script_sigs.append(varbytes(f"input {i} scriptSig"))
        take(4, f"input {i} sequence")
    n_out = varint("output count")
    if n_out == 0 or n_out > (len(raw) - pos) // 9 + 1:
        raise LedgerError(
            f"raw transaction output count {n_out} is "
            f"impossible for {len(raw)} bytes")
    total_out = 0
    for i in range(n_out):
        value = int.from_bytes(
            take(8, f"output {i} value"), "little")
        if value > _MAX_MONEY_SATS:
            raise LedgerError(
                f"raw transaction output {i} pays {value} sats, "
                f"over the money supply")
        total_out += value
        varbytes(f"output {i} script")
    if total_out > _MAX_MONEY_SATS:
        raise LedgerError(
            "raw transaction outputs exceed the money supply")
    body_end = pos
    witnesses = [[] for _ in range(n_in)]
    if segwit:
        witnesses = []
        for i in range(n_in):
            items = [varbytes(f"input {i} witness item")
                     for _ in range(varint(f"input {i} witness"))]
            witnesses.append(items)
    locktime = take(4, "locktime")
    if pos != len(raw):
        raise LedgerError(
            f"raw transaction has {len(raw) - pos} trailing "
            f"bytes after the locktime")
    if segwit and not any(witnesses):
        raise LedgerError(
            "raw transaction uses segwit serialization with "
            "every witness empty (superfluous witness record, "
            "BIP 144); no node relays it -- re-serialize it "
            "in legacy form")
    # TX_FORMAT.md D4, by layering: a P2A anchor input is empty by
    # design and the bytes do not show the previous output, so
    # signature material is caller policy for exactly one declared
    # input.  The declaration is not proof the coin is an anchor --
    # the node judges that, and a misdeclared draft is refused
    # there -- but it covers one input only, that input must be
    # exactly empty (an anchor spend with material is not one), and
    # --expect-txid still binds the hex to the verified txid.
    if anchor_input is not None and (
            type(anchor_input) is not int
            or not 0 <= anchor_input < n_in):
        raise LedgerError(
            f"anchor input {anchor_input!r} is not an input index "
            f"of this {n_in}-input transaction")
    for i in range(n_in):
        if i == anchor_input:
            if script_sigs[i] or witnesses[i]:
                raise LedgerError(
                    f"raw transaction input {i} is declared the "
                    f"P2A anchor but carries scriptSig or witness "
                    f"material; an anchor spend is exactly empty")
            continue
        if not script_sigs[i] and not any(witnesses[i]):
            raise LedgerError(
                f"raw transaction input {i} carries no "
                f"signature material; refusing to broadcast an "
                f"unsigned draft (declare a P2A anchor input "
                f"with --anchor-input if that is what it is)")
    stripped = version + raw[body_start:body_end] + locktime
    digest = hashlib.sha256(
        hashlib.sha256(stripped).digest()).digest()
    return digest[::-1].hex()


def _broadcast(raw_hex, expect_txid, source="node", anchor_input=None):
    """Broadcast one signed raw Signet tx, gated, or refuse.

    The computed txid must equal --expect-txid before anything
    leaves the machine. A tx the source already knows is
    reported as already known and NOT rebroadcast (RUNBOOK
    section 8: never silently rebroadcast). The source's answer
    must name the same txid; a transport failure or a mismatched
    answer after submission is reported as an uncertain outcome
    to check by txid, never as a clean failure to retry."""
    _require_txid(expect_txid)
    txid = _raw_tx_txid(raw_hex, anchor_input=anchor_input)
    if txid != expect_txid:
        raise LedgerError(
            f"raw transaction computes txid {txid}, not the "
            f"expected {expect_txid}; refusing to broadcast a "
            f"transaction the gates did not verify")
    if source == "public-api":
        known = _public_api_get_json(
            f"/tx/{txid}", allow_not_found=True)
        if known is not None:
            if known.get("txid") != txid:
                raise LedgerError(
                    f"public Signet API answered tx "
                    f"{known.get('txid')!r} for requested tx "
                    f"{txid}; refusing to broadcast on "
                    f"inconsistent evidence")
            return {"txid": txid, "broadcast": False,
                    "already_known": True, "source": source}
        try:
            answer = _public_api_request(
                "/tx", "text/plain",
                data=raw_hex.lower().encode("ascii"))
        except _PublicApiHttpError:
            raise  # definite refusal; the reason is in the text
        except LedgerError as exc:
            raise LedgerError(
                f"broadcast outcome for tx {txid} is uncertain "
                f"({exc}); check the txid on the public API "
                f"before retrying -- do not rebroadcast blindly"
            ) from None
        if answer.strip() != txid:
            raise LedgerError(
                f"public Signet API answered {answer.strip()!r} "
                f"for broadcast of tx {txid}; outcome uncertain, "
                f"check the txid before retrying -- do not "
                f"rebroadcast blindly")
        return {"txid": txid, "broadcast": True,
                "already_known": False, "source": source}
    known = _bitcoin_cli("getrawtransaction", txid, "true")
    if known.returncode == 0 and \
            _node_json(known, f"tx {txid}").get("txid") == txid:
        return {"txid": txid, "broadcast": False,
                "already_known": True, "source": source}
    proc = _bitcoin_cli("sendrawtransaction", raw_hex.lower())
    if proc.returncode != 0:
        raise LedgerError(
            f"Signet node refused broadcast of tx {txid}: "
            f"{proc.stderr.strip() or proc.stdout.strip()}")
    if proc.stdout.strip() != txid:
        raise LedgerError(
            f"Signet node answered {proc.stdout.strip()!r} for "
            f"broadcast of tx {txid}; outcome uncertain, check "
            f"the txid before retrying -- do not rebroadcast "
            f"blindly")
    return {"txid": txid, "broadcast": True,
            "already_known": False, "source": source}


def _confirmations(tx, what):
    conf = tx.get("confirmations", 0)
    if type(conf) is not int or conf < 0:
        raise LedgerError(
            f"Signet node reported malformed confirmations "
            f"for {what}: {conf!r}")
    return conf


def _value_sats(vout, what):
    """One node output's value in satoshis, exactly.

    A bool, a non-numeric or non-finite value, or a sub-satoshi
    remainder refuses instead of crashing Decimal/int or --
    worse -- truncating into a split the ledger then verifies
    against the wrong number. Premise check 2026-12-14: the
    magnitude was unbounded, so a node value of "1e999999"
    crashed with decimal.Overflow (only InvalidOperation was
    caught) and "1e5000" converted to an int past Python's
    4300-digit limit that then crashed printing the status --
    both reproduced. An output value outside 0..money supply
    is malformed evidence, refused before any int conversion,
    like every other public-API value read."""
    value = vout.get("value", 0) if isinstance(vout, dict) else None
    if isinstance(value, bool) or not isinstance(
            value, (int, float, str)):
        raise LedgerError(
            f"Signet node reported malformed value for {what}: "
            f"{value!r:.100}")
    try:
        sats = Decimal(str(value)) * 100_000_000
    except (InvalidOperation, DecimalOverflow, ValueError):
        raise LedgerError(
            f"Signet node reported malformed value for {what}: "
            f"{value!r:.100}") from None
    if not sats.is_finite() or sats != sats.to_integral_value() \
            or sats < 0 or sats > _MAX_MONEY_SATS:
        raise LedgerError(
            f"Signet node reported non-satoshi value for {what}: "
            f"{value!r:.100}")
    return int(sats)


def _output_address(vout):
    script = vout.get("scriptPubKey") if isinstance(vout, dict) \
        else None
    if not isinstance(script, dict):
        return None
    return script.get("address")


def _tx_list(tx, field, txid):
    entries = tx.get(field, [])
    if not isinstance(entries, list) or not all(
            isinstance(e, dict) for e in entries):
        raise LedgerError(
            f"Signet node reported malformed {field} for tx "
            f"{txid}")
    return entries


def _require_unspent(txid, vout, address, sats, source="node"):
    """Refuse unless txid:vout is still unspent AND confirmed,
    paying exactly `sats` to `address` -- the live lock, not its
    history.

    Confirmed is judged here, at every read, not only at fund
    time (premise check 2026-12-14): a reorg can drop a funding
    tx back to the mempool between fund and activate, where
    gettxout (mempool included) still returns its output unspent
    at 0 confirmations and the public-API outspend still reads
    spent=false -- so activate minted against a lock that was no
    longer confirmed, RBF/double-spendable. A missing or malformed
    confirmations field refuses too (_confirmations defaults a
    missing field to 0)."""
    out = _signet_tx_out(txid, vout, source)
    if out is None:
        raise LedgerError(
            f"funding output {txid}:{vout} is already spent; "
            "the lock it paid has left the vault, so it backs "
            "no funding or mint")
    value_sats = _value_sats(out, f"output {txid}:{vout}")
    out_address = _output_address(out)
    if value_sats != sats or out_address != address:
        raise LedgerError(
            f"unspent output {txid}:{vout} pays {value_sats} sats "
            f"to {out_address}, not {sats} sats to the vault "
            f"funding address {address}")
    if _confirmations(out, f"output {txid}:{vout}") < 1:
        raise LedgerError(
            f"funding output {txid}:{vout} has 0 confirmations; "
            "a mempool or reorged-out lock backs no funding or "
            "mint -- wait for a confirmation, and treat a lock "
            "that lost one as an incident, not a retry")


def _signet_funding_evidence(txid, address, sats, source="node"):
    """(confirmations, output evidence) for one funding tx.

    The tx must contain exactly one output paying `sats` to the
    vault's bound funding `address`, and that output must still be
    unspent (`gettxout`, mempool included). Zero matches means the
    lock went somewhere else (or for the wrong amount); more than
    one means the evidence is ambiguous; a spent match means the
    collateral already left through a CET, a refund, or a
    conflicting spend. All are refused here, before the ledger is
    touched."""
    tx = _signet_tx(txid, source)
    matches = []
    for vout in _tx_list(tx, "vout", txid):
        if _output_address(vout) == address and \
                _value_sats(vout, f"tx {txid} output") == sats:
            n = vout.get("n")
            if type(n) is not int or n < 0:
                raise LedgerError(
                    f"Signet node reported malformed output "
                    f"index for tx {txid}: {n!r}")
            matches.append(n)
    if len(matches) != 1:
        raise LedgerError(
            f"funding tx {txid} has {len(matches)} outputs paying "
            f"{sats} sats to the vault funding address {address}; "
            "exactly one is required")
    _require_unspent(txid, matches[0], address, sats, source)
    confirmations = _confirmations(tx, f"tx {txid}")
    # The funding block's timestamp rides in the evidence: the
    # ledger judges the 24 h proposal window on when the lock
    # confirmed, not when the operator books it (a booking after
    # the window over an in-window lock is confirmed-funding).
    block_time = tx.get("blocktime")
    if confirmations >= 1 and (type(block_time) is not int
                               or block_time <= 0):
        raise LedgerError(
            f"Signet source reported malformed block time for "
            f"confirmed tx {txid}: {block_time!r}; the proposal "
            "window cannot be judged without it")
    return confirmations, {
        "address": address, "sats": sats, "vout": matches[0],
        "unspent": True, "block_time": block_time}


def _cet_evidence_from_tx(tx):
    """CET evidence {confirmations, inputs, outputs} from a node tx.

    Pure extraction; the ledger checks it against the vault's
    funding outpoints, payout addresses, and CET split."""
    if not isinstance(tx, dict):
        raise LedgerError("Signet node returned a non-object tx")
    txid = tx.get("txid", "?")
    return {
        "confirmations": _confirmations(tx, f"tx {txid}"),
        "inputs": [{"txid": vin.get("txid"), "vout": vin.get("vout")}
                   for vin in _tx_list(tx, "vin", txid)],
        "outputs": [
            {"address": _output_address(vout),
             "sats": _value_sats(vout, f"tx {txid} output")}
            for vout in _tx_list(tx, "vout", txid)],
    }


def _record_funding(vault):
    """The vault's funding record as a dict, {} when absent or
    malformed.

    Premise check 2026-12-14: the CLI helpers that read the
    record before the ledger judges it assumed `funding` is an
    object, so a hand-edited record carrying a string/array
    there crashed settle/cancel/activate with AttributeError
    instead of reaching the ledger's clean refusal -- and
    cancel, the safe exit for a bad record, crashed on exactly
    the records it exists for. A non-object funding record has
    no mode; the ledger's funding checker flags it and every
    operation (or cancel's plain exit) judges it there."""
    funding = vault.get("funding")
    return funding if isinstance(funding, dict) else {}


def _cet_args(args, ledger, vault_id):
    """(cet_txid, cet_evidence) for settle/redeem/roll/gap-default.

    The mode comes from the vault's recorded funding, never from a
    caller flag: a Signet-funded vault settles only against a CET
    read back from the node, and a fixture vault never touches the
    node. The ledger re-checks all of it."""
    vault = ledger.status(vault_id)
    mode = _record_funding(vault).get("mode")
    if mode == "signet":
        if not args.cet_txid:
            raise LedgerError(
                "signet-funded vault settles only against a "
                "broadcast CET: --cet-txid is required")
        return args.cet_txid, _cet_evidence_from_tx(
            _signet_tx(args.cet_txid, args.signet_source))
    return args.cet_txid, None


def _refund_args(args, ledger, vault_id):
    """(refund_txid, refund_evidence) for cancel.

    Premise check 2026-12-13: Ledger.cancel existed with its
    joint-refund gate, but the CLI had no cancel command at all,
    so an expired proposal could not be cancelled and a FUNDED
    vault's broadcast joint refund could not be booked by the
    operator -- the exit existed only as a library call. The
    evidence source follows the vault's recorded state/mode,
    never a caller flag, exactly like _cet_args: a Signet
    FUNDED/ACTIVE vault's refund evidence is read back from the
    node (a --refund-evidence file is refused, never
    substituted; an ACTIVE vault left on the fixture branch
    could not supply node evidence for its dead-oracle refund
    at all, premise check 2026-12-14); a
    fixture FUNDED/ACTIVE vault takes the evidence file (its refund
    claim needs the same proof, labelled fixture); a PROPOSED
    or bad-record vault cancels plainly and the ledger refuses
    any refund claim attached to it."""
    vault = ledger.status(vault_id)
    mode = _record_funding(vault).get("mode")
    if vault.get("state") in ("FUNDED", "ACTIVE") \
            and mode == "signet":
        if args.refund_evidence:
            raise LedgerError(
                "signet-funded vault cancels only against the "
                "joint refund read back from the node; "
                "--refund-evidence is fixture-only and cannot "
                "substitute for the broadcast transaction")
        if not args.refund_txid:
            return None, None  # ledger: plain safe exit or refusal
        return args.refund_txid, _cet_evidence_from_tx(
            _signet_tx(args.refund_txid, args.signet_source))
    evidence = (_load_refund_evidence(args.refund_evidence)
                if args.refund_evidence else None)
    return args.refund_txid, evidence


def _funding_unspent(ledger, vault_id, source="node"):
    """{"user": True, "hp": True} re-read from the node for a
    Signet-funded vault, else None (fixture: no chain to read).

    Activation mints, so both funding outputs are re-proved
    unspent at that moment; a spend between fund and activate
    refuses here and in the ledger."""
    vault = ledger.status(vault_id)
    funding = _record_funding(vault)
    if funding.get("mode") != "signet":
        return None
    # Both sides' recorded outpoints are judged before any node
    # read: a Signet record missing its txids/outputs (or carrying
    # them edited to text) crashed here with KeyError/TypeError
    # before the ledger could refuse the edited record cleanly
    # (premise check 2026-12-14), and a nonsense sats/address was
    # carried into the node comparison instead of refused.
    reads = []
    for role in ("user", "hp"):
        txid = _require_txid(funding.get(f"{role}_txid"))
        output = funding.get(f"{role}_output")
        if not isinstance(output, dict):
            raise LedgerError(
                f"recorded {role} funding output is not an "
                f"object; refusing to activate against an edited "
                f"funding record status() flags as unaudited")
        vout, address, sats = (output.get("vout"),
                               output.get("address"),
                               output.get("sats"))
        if type(vout) is not int or not 0 <= vout <= 0xFFFF_FFFF \
                or not isinstance(address, str) or not address \
                or type(sats) is not int \
                or not 1 <= sats <= _MAX_MONEY_SATS:
            raise LedgerError(
                f"recorded {role} funding output "
                f"{{vout: {vout!r:.60}, address: "
                f"{address!r:.60}, sats: {sats!r:.60}}} is "
                f"malformed; refusing to activate against an "
                f"edited funding record status() flags as "
                f"unaudited")
        reads.append((txid, vout, address, sats))
    for txid, vout, address, sats in reads:
        _require_unspent(txid, vout, address, sats, source)
    return {"user": True, "hp": True}


def _expected_funding(ledger, vault_id, attestation=None):
    """(funding address, per-side sats) a funding tx must pay.

    For a roll the successor vault has the same party keys (hence
    the same funding address) and locks M / P1 per side."""
    vault = ledger.status(vault_id)
    address = vault.get("funding_address")
    if address is not None and address != "" and \
            not isinstance(address, str):
        raise LedgerError(
            f"recorded funding_address is not a string "
            f"({type(address).__name__}); refusing to read "
            f"funding evidence against an edited record "
            f"status() flags as unaudited")
    if not address:  # pre-binding record: derive from the keys
        address = vault_address.funding_address(
            _hex_arg(vault.get("user_pubkey"), "recorded user_pubkey"),
            _hex_arg(vault.get("hp_pubkey"),
                     "recorded hp_pubkey"))["address"]
    if attestation is not None:
        # Judged before the division: a roll attestation missing
        # its price (or carrying 0/text) crashed here with
        # KeyError/ZeroDivisionError/TypeError instead of the
        # clean refusal every other gate gives (premise check
        # 2026-12-14); the ledger re-verifies the attestation
        # itself before booking anything.
        price = attestation.get("price_usd_cents") \
            if isinstance(attestation, dict) else None
        if type(price) is not int or price <= 0:
            raise LedgerError(
                f"attestation price_usd_cents must be a positive "
                f"integer, not {price!r}; refusing to read funding "
                "evidence against an unpriced successor")
        # The recorded mint is judged the same way: missing or
        # text crashed the division, and a hand-edited mint past
        # u64 derived a per-side lock past the money supply that
        # was carried into the node comparison (premise check
        # 2026-12-14). The ledger re-derives the terms itself
        # before booking; this only keeps the pre-read honest.
        mint = vault.get("mint_cents")
        if type(mint) is not int or not 1 <= mint <= 2**64 - 1:
            raise LedgerError(
                f"recorded mint_cents must be a positive u64 "
                f"integer, not {mint!r:.60}; refusing to read "
                f"funding evidence against an edited record "
                f"status() flags as unaudited")
        sats = collateral_sats(mint, price)
    else:
        sats = vault.get("collateral_sats_per_side")
    if type(sats) is not int or not 1 <= sats <= _MAX_MONEY_SATS:
        raise LedgerError(
            f"expected per-side funding must be 1..money-supply "
            f"satoshis, not {sats!r:.60}; refusing to read "
            f"funding evidence against an edited record "
            f"status() flags as unaudited")
    return address, sats


def _funding_args(args, ledger, vault_id, prefix="", attestation=None):
    user_txid = getattr(args, prefix + "user_txid")
    hp_txid = getattr(args, prefix + "hp_txid")
    if args.mode == "signet":
        address, sats = _expected_funding(ledger, vault_id, attestation)
        user_conf, user_out = _signet_funding_evidence(
            user_txid, address, sats, args.signet_source)
        hp_conf, hp_out = _signet_funding_evidence(
            hp_txid, address, sats, args.signet_source)
        return {
            "user_txid": user_txid, "hp_txid": hp_txid,
            "user_confirmations": user_conf,
            "hp_confirmations": hp_conf,
            "user_funding_output": user_out,
            "hp_funding_output": hp_out,
            "mode": "signet",
        }
    return {
        "user_txid": user_txid, "hp_txid": hp_txid,
        "user_confirmations": 1, "hp_confirmations": 1,
        "mode": "offline-fixture",
    }


def main(argv=None):
    parser = _Parser(description="SATD Phase 1 CLI (WP4)")
    parser.add_argument("--ledger", default="satd-ledger.json",
                        help="ledger JSON file (default: %(default)s)")
    parser.add_argument(
        "--signet-source", choices=("node", "public-api"),
        default="node",
        help="where Signet evidence is read back from (and, for "
             "broadcast, submitted to): the local "
             "node (default) or the pinned public Signet API "
             "(blockstream.info, then mempool.space, /signet/api) "
             "for a machine whose node cannot sync; the same "
             "evidence gates "
             "apply either way")
    sub = parser.add_subparsers(dest="cmd", required=True,
                                parser_class=_Parser)

    p = sub.add_parser("propose")
    p.add_argument("--user-pubkey", required=True, help="33-byte compressed hex")
    p.add_argument("--hp-pubkey", required=True, help="33-byte compressed hex")
    p.add_argument("--oracle-pubkey", required=True, help="32-byte x-only hex")
    p.add_argument("--mint-cents", type=_canonical_int, default=1_000_000)
    p.add_argument("--p0-cents", type=_canonical_int, default=9_000_000)
    p.add_argument("--created-at", type=_canonical_int)
    p.add_argument("--cet-fee-sats", type=_canonical_int, default=212,
                   help="agreed CET miner fee recorded in the vault "
                        "terms (default: %(default)s, the signed "
                        "212 vB CET at 1 sat/vB); settlement "
                        "evidence must carry exactly this fee")
    p.add_argument("--refund-fee-per-side-sats", type=_canonical_int, default=106,
                   help="agreed joint-refund fee share per side "
                        "(default: %(default)s)")

    p = sub.add_parser("fund")
    p.add_argument("vault_id")
    p.add_argument("--user-txid", required=True)
    p.add_argument("--hp-txid", required=True)
    p.add_argument("--mode", choices=("signet", "offline-fixture"),
                   default="signet")
    p.add_argument("--now", type=_canonical_int,
                   help="rehearsal funding time within the 24 h "
                        "proposal window, offline-fixture only "
                        "(default: wall clock)")

    p = sub.add_parser("activate")
    p.add_argument("vault_id")
    p.add_argument("--now", type=_canonical_int,
                   help="rehearsal activation time before maturity, "
                        "offline-fixture only (default: wall clock)")

    for name in ("settle", "redeem"):
        p = sub.add_parser(name)
        p.add_argument("vault_id")
        p.add_argument("--attestation", required=True,
                       help="attestation JSON (or oracle evidence file)")
        p.add_argument("--oracle-pubkey", required=True)
        p.add_argument("--cet-txid")
        p.add_argument("--now", type=_canonical_int,
                       help="rehearsal verification time, "
                            "offline-fixture vaults only "
                            "(default: wall clock)")
        if name == "settle":
            p.add_argument(
                "--manual", action="store_true",
                help="label a pre-maturity settle as manual "
                     "(Phase 1 WP5 acceptance only; recorded)")

    p = sub.add_parser("roll")
    p.add_argument("vault_id")
    p.add_argument("--attestation", required=True)
    p.add_argument("--oracle-pubkey", required=True)
    p.add_argument("--cet-txid")
    p.add_argument("--now", type=_canonical_int,
                   help="rehearsal verification time, "
                        "offline-fixture vaults only")
    p.add_argument("--manual", action="store_true",
                   help="label a below-trigger roll as manual "
                        "(Phase 1 WP5 acceptance only; recorded)")
    p.add_argument("--hp-available-topup-sats", type=_canonical_int,
                   help="fail closed if the top-up exceeds this")
    p.add_argument("--successor-created-at", type=_canonical_int,
                   help="epoch second the successor vault's terms "
                        "were agreed (at/after the attestation "
                        "twap_end, before its funding/exit set "
                        "were built); the successor is booked "
                        "with exactly this created_at, so its "
                        "vault_id and maturity/refund unlock match "
                        "the co-signed exit set instead of the "
                        "later booking time (default: booking "
                        "time)")
    p.add_argument("--new-user-txid")
    p.add_argument("--new-hp-txid")
    p.add_argument("--mode", choices=("signet", "offline-fixture"),
                   default="signet")

    p = sub.add_parser("seed-fund")
    p.add_argument("--sats", type=_canonical_int, required=True)
    p.add_argument("--note", default="")

    p = sub.add_parser("gap-default")
    p.add_argument("vault_id")
    p.add_argument("--attestation", required=True,
                   help="default attestation JSON (below the DLC floor)")
    p.add_argument("--oracle-pubkey", required=True)
    p.add_argument("--cet-txid")
    p.add_argument("--now", type=_canonical_int,
                   help="rehearsal verification time, "
                        "offline-fixture vaults only")

    p = sub.add_parser("cancel")
    p.add_argument("vault_id")
    p.add_argument("--refund-txid",
                   help="joint refund transaction id (FUNDED/ACTIVE "
                        "vaults only, at/after maturity + 7 days; "
                        "Signet "
                        "evidence is read back from the node)")
    p.add_argument("--refund-evidence",
                   help="refund evidence JSON file "
                        "{confirmations, inputs, outputs} "
                        "(offline-fixture vaults only)")
    p.add_argument("--reason", default="funding timeout")
    p.add_argument("--now", type=_canonical_int,
                   help="rehearsal cancellation time, "
                        "offline-fixture vaults only "
                        "(default: wall clock)")

    p = sub.add_parser("accrue-stability-fee")
    p.add_argument("vault_id")
    p.add_argument("--days", type=_canonical_int, required=True,
                   help="whole days already elapsed since activation "
                        "(or since the last accrual); the ledger "
                        "refuses a period ending after now")
    p.add_argument("--now", type=_canonical_int,
                   help="rehearsal accrual time, "
                        "offline-fixture vaults only "
                        "(default: wall clock)")

    p = sub.add_parser("status")
    p.add_argument("vault_id", nargs="?")

    p = sub.add_parser("broadcast")
    p.add_argument("--raw-hex", required=True,
                   help="signed raw Signet transaction hex "
                        "(funding, CET, or refund)")
    p.add_argument("--expect-txid", required=True,
                   help="the txid the Rust gates verified for "
                        "this hex; broadcast refuses unless the "
                        "hex computes exactly this txid")
    p.add_argument("--anchor-input", type=_canonical_int,
                   help="index of the one P2A anchor input, empty "
                        "by design (the CPFP child); every other "
                        "input still needs signature material, "
                        "and the node still judges whether the "
                        "coin really is an anchor")

    p = sub.add_parser("signet-balance")
    p.add_argument("addresses", nargs="+",
                   help="Signet wallet address(es) to read "
                        "(tb1q.../tb1p...); WP5 readiness is "
                        "both wallets in one call")
    p.add_argument("--require-sats", type=_canonical_int,
                   help="refuse (after printing every balance) "
                        "unless each address holds at least this "
                        "many confirmed, unspent satoshis -- the "
                        "collateral plus funding fee each side "
                        "must lock")

    sub.add_parser(
        "signet-tip",
        help="the Signet chain clock (height + now, cross-"
             "checked) the refund locktime is derived from")

    p = sub.add_parser("signet-tx")
    p.add_argument("txids", nargs="+",
                   help="Signet txid(s) to read (64 lowercase "
                        "hex); WP5 confirmation waits are the "
                        "funding pair in one call")
    p.add_argument("--require-confirmations", type=_canonical_int,
                   help="refuse (after printing every status) "
                        "unless each tx is known with at least "
                        "this many confirmations")
    p.add_argument("--expect-payment",
                   help="FROM:TO:MIN_SATS -- the single tx named "
                        "must be a plain payment from FROM to TO "
                        "of at least MIN_SATS (the WP1 test "
                        "payment read: confirmation alone proves "
                        "some tx confirmed, not that the user "
                        "paid the HP); refuse after printing "
                        "unless verified")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "broadcast":
            # No ledger is loaded or touched: broadcast is an
            # operator network action, and a corrupt ledger file
            # must neither block it nor be mutated by it. Booking
            # still happens only via fund/settle read-back.
            _print(_broadcast(args.raw_hex, args.expect_txid,
                              args.signet_source,
                              anchor_input=args.anchor_input))
            return 0
        if args.cmd == "signet-tip":
            # No ledger either: a chain-clock read. Public API
            # only, chosen explicitly -- the local node sits at
            # block 0, and a refund locktime derived from that
            # height is already past on the real chain, so the
            # joint refund would be spendable as soon as funding
            # confirms; never substituted silently.
            if args.signet_source != "public-api":
                raise LedgerError(
                    "signet-tip reads the pinned public Signet "
                    "API only; pass --signet-source public-api "
                    "before the subcommand (the local node "
                    "cannot sync, so its height would derive a "
                    "refund locktime already past on the real "
                    "chain)")
            _print(_signet_tip())
            return 0
        if args.cmd == "signet-balance":
            # No ledger either: a readiness read. Public API
            # only, chosen explicitly -- the local node cannot
            # sync (WP1_ENVIRONMENT.md section 5), so a node
            # balance would read a stale chain as empty and
            # stall WP5 on a false zero; never substituted
            # silently in either direction.
            if args.signet_source != "public-api":
                raise LedgerError(
                    "signet-balance reads the pinned public "
                    "Signet API only; pass --signet-source "
                    "public-api before the subcommand (the local "
                    "node cannot sync, so its balance would be "
                    "a stale zero)")
            if args.require_sats is not None \
                    and args.require_sats <= 0:
                raise LedgerError(
                    "--require-sats must be a positive number "
                    "of satoshis")
            # Every address validated, and no address twice,
            # before any request: readiness is both wallets,
            # and the same wallet pasted twice must not pass
            # for the pair.
            for address in args.addresses:
                _require_signet_address(address)
            _require_distinct(args.addresses, "address")
            balances = [_signet_balance(a)
                        for a in args.addresses]
            _print(balances)
            if args.require_sats is not None:
                short = [
                    f"{b['address']} holds "
                    f"{b['confirmed_utxo_sats']} confirmed sats, "
                    f"{args.require_sats - b['confirmed_utxo_sats']}"
                    f" short of the required "
                    f"{args.require_sats}"
                    for b in balances
                    if b["confirmed_utxo_sats"] < args.require_sats]
                if short:
                    raise LedgerError(
                        "WP5 readiness not met: "
                        + "; ".join(short))
            return 0
        if args.cmd == "signet-tx":
            # No ledger either: a confirmation read. Public API
            # only, chosen explicitly -- the local node cannot
            # sync, so a real Signet tx would read as unknown
            # there and a confirmed funding pair would look
            # dropped; never substituted silently.
            if args.signet_source != "public-api":
                raise LedgerError(
                    "signet-tx reads the pinned public Signet "
                    "API only; pass --signet-source public-api "
                    "before the subcommand (the local node "
                    "cannot sync, so a confirmed tx would read "
                    "as unknown there)")
            if args.require_confirmations is not None \
                    and args.require_confirmations <= 0:
                raise LedgerError(
                    "--require-confirmations must be a "
                    "positive number of confirmations")
            # Every txid validated, and no txid twice, before
            # any request: the funding-pair wait is two
            # transactions, and the same txid pasted twice must
            # not pass for both sides.
            for txid in args.txids:
                _require_txid(txid)
            _require_distinct(args.txids, "txid")
            expect_payment = None
            if args.expect_payment is not None:
                if len(args.txids) != 1:
                    raise LedgerError(
                        "--expect-payment verifies one payment "
                        "tx; name exactly one txid (the funding "
                        "pair and CET reads take no payment "
                        "expectation -- fund/settle verify "
                        "their outputs)")
                expect_payment = _parse_expect_payment(
                    args.expect_payment)
            statuses = [_signet_tx_status(
                            t, expect_payment=expect_payment)
                        for t in args.txids]
            _print(statuses)
            if expect_payment is not None \
                    and not statuses[0]["payment"]["verified"]:
                raise LedgerError(
                    "payment requirement not met: "
                    + statuses[0]["payment"]["reason"])
            if args.require_confirmations is not None:
                short = []
                for s in statuses:
                    if s["confirmations"] \
                            >= args.require_confirmations:
                        continue
                    if not s["known"]:
                        short.append(
                            f"{s['txid']} is not known to "
                            f"the public Signet API (never "
                            f"broadcast, dropped, or a wrong "
                            f"txid)")
                    else:
                        short.append(
                            f"{s['txid']} has "
                            f"{s['confirmations']} "
                            f"confirmation(s), short of the "
                            f"required "
                            f"{args.require_confirmations}")
                if short:
                    raise LedgerError(
                        "confirmation requirement not met: "
                        + "; ".join(short))
            return 0
        # Inside the try: a refused ledger file is a clean
        # "rejected:" exit, not a traceback.
        ledger = Ledger(args.ledger)
        if args.cmd == "propose":
            vault = ledger.propose(
                user_pubkey33=_hex_arg(args.user_pubkey, "--user-pubkey"),
                hp_pubkey33=_hex_arg(args.hp_pubkey, "--hp-pubkey"),
                oracle_pubkey32=_hex_arg(args.oracle_pubkey,
                                         "--oracle-pubkey"),
                mint_cents=args.mint_cents, p0_cents=args.p0_cents,
                created_at=args.created_at,
                cet_fee_sats=args.cet_fee_sats,
                refund_fee_per_side_sats=(
                    args.refund_fee_per_side_sats))
            _print(vault)
        elif args.cmd == "fund":
            _print(ledger.fund(
                args.vault_id, now=args.now,
                **_funding_args(args, ledger, args.vault_id)))
        elif args.cmd == "activate":
            _print(ledger.activate(
                args.vault_id, now=args.now,
                funding_unspent=_funding_unspent(
                    ledger, args.vault_id, args.signet_source)))
        elif args.cmd in ("settle", "redeem"):
            fn = ledger.settle if args.cmd == "settle" else ledger.redeem
            cet_txid, cet_evidence = _cet_args(
                args, ledger, args.vault_id)
            kwargs = {"manual": True} if getattr(args, "manual", False) \
                else {}
            vault, cet = fn(
                args.vault_id, _load_attestation(args.attestation),
                _hex_arg(args.oracle_pubkey, "--oracle-pubkey"),
                now=args.now,
                cet_txid=cet_txid, cet_evidence=cet_evidence, **kwargs)
            _print({"vault": vault, "cet": cet})
        elif args.cmd == "roll":
            attestation = _load_attestation(args.attestation)
            new_funding = None
            if args.new_user_txid or args.new_hp_txid:
                if not (args.new_user_txid and args.new_hp_txid):
                    raise LedgerError(
                        "roll funding needs both --new-user-txid and "
                        "--new-hp-txid")
                new_funding = _funding_args(
                    args, ledger, args.vault_id, prefix="new_",
                    attestation=attestation)
            cet_txid, cet_evidence = _cet_args(
                args, ledger, args.vault_id)
            old, new, detail = ledger.roll(
                args.vault_id, attestation,
                _hex_arg(args.oracle_pubkey, "--oracle-pubkey"),
                now=args.now,
                cet_txid=cet_txid, cet_evidence=cet_evidence,
                hp_available_topup_sats=args.hp_available_topup_sats,
                new_funding=new_funding, manual=args.manual,
                successor_created_at=args.successor_created_at)
            _print({"old_vault": old, "new_vault": new, "detail": detail})
        elif args.cmd == "seed-fund":
            _print({"insurance_fund_sats": ledger.seed_insurance_fund_sats(
                args.sats, note=args.note)})
        elif args.cmd == "gap-default":
            cet_txid, cet_evidence = _cet_args(
                args, ledger, args.vault_id)
            vault, detail = ledger.gap_default(
                args.vault_id, _load_attestation(args.attestation),
                _hex_arg(args.oracle_pubkey, "--oracle-pubkey"),
                now=args.now,
                cet_txid=cet_txid, cet_evidence=cet_evidence)
            _print({"vault": vault, "detail": detail})
        elif args.cmd == "cancel":
            refund_txid, refund_evidence = _refund_args(
                args, ledger, args.vault_id)
            _print(ledger.cancel(
                args.vault_id, now=args.now, reason=args.reason,
                refund_txid=refund_txid,
                refund_evidence=refund_evidence))
        elif args.cmd == "accrue-stability-fee":
            # Premise check 2026-12-14: Ledger.accrue_stability_fee
            # existed (with its elapsed-time period gate) but the
            # CLI had no command for it, so the operator could not
            # book the stability fee -- or its 20% insurance-fund
            # share -- through the lifecycle driver at all; the
            # fee existed only as a library call. The clock rule
            # is the ledger's: --now is a rehearsal clock for
            # offline-fixture vaults only, wall time for Signet.
            fee_cents = ledger.accrue_stability_fee(
                args.vault_id, days=args.days, now=args.now)
            _print({"vault_id": args.vault_id, "days": args.days,
                    "stability_fee_cents": fee_cents,
                    "insurance_fund_cents":
                        ledger.status()["insurance_fund_cents"]})
        elif args.cmd == "status":
            _print(ledger.status(args.vault_id))
    except LedgerError as exc:
        sys.exit(f"rejected: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

# SATD Phase 1 single-oracle attestation service (PHASE1_PLAN.md WP3).
#
# Implements DLC_ORACLE_SPEC.md sections 5.2 (price computation),
# 5.3 (attestation message format) and 5.4 (circuit breaker, reading
# (b) — see RUNBOOK.md section 3 for which reading this service
# implements and why the two readings must never be confused).
#
# One signer in Phase 1. The attestation format is already
# threshold-ready: only the signer changes when the FROST 5-of-7 set
# replaces it (spec section 5.3, PHASE1_PLAN.md WP7).
#
# Signet only. No mainnet, no token, no real funds. The oracle never
# holds funds and cannot move them; it only attests prices.

import hashlib
import json
import math
import re
import statistics
import threading
import time
import urllib.error
import urllib.request
from decimal import Decimal, InvalidOperation

from bip340 import (
    adaptor_point,
    pubkey_from_secret,
    scalar_point_compressed,
    schnorr_sign,
    schnorr_sign_with_nonce,
    schnorr_verify,
)

SOURCES = ("binance", "coinbase", "kraken", "bitstamp")
MIN_SOURCES = 3  # spec section 5.3: at least 3 of the 4 must be present.
DISCARD_TOL = 0.01  # discard a source more than 1% from the median.
TWAP_WINDOW_SECONDS = 3600  # 1 hour, spec section 5.3.
# Spec section 5.2: sampled at least once per minute (60+ samples).
# One missed minute is tolerated (sampler jitter / a dropped fetch),
# so no gap inside the window may exceed two minutes.
MAX_SAMPLE_GAP_SECONDS = 120
FRESHNESS_SECONDS = 600  # TWAP window must end within 10 min of signing.
CANDLE_SECONDS = 60  # 1-minute candles; a close exists at open + 60s.
ATTESTATION_VERSION = 1
ATTESTATION_TYPES = ("settlement", "roll_check", "maturity", "default")
BREAKER_THRESHOLD = 0.20  # spec section 5.4, strict `>`.


class SourceDisagreementError(ValueError):
    """Venues disagree beyond tolerance; there is no attestable price."""


# Venue registry (AUD-15).  Four centralised exchanges, one of them
# region-blocked from this environment, is 3-of-3 in practice: no
# redundancy, one kind of venue, correlated failure.  The structure
# below is what a heterogeneous set is configured through -- kind and
# jurisdiction are declared per source, and `source_set_gate` states
# the target -- but no feed is invented here: an on-chain or DEX
# source enters this table when a fetcher for it exists and its
# manipulation cost has been measured, not when a name would look
# good in a table.  Today the gate fails, and says so.
SOURCE_REGISTRY = {
    "binance": {"kind": "cex", "pair": "BTCUSDT", "reachable": False},
    "coinbase": {"kind": "cex", "pair": "BTC-USD", "reachable": True},
    "kraken": {"kind": "cex", "pair": "XBTUSD", "reachable": True},
    "bitstamp": {"kind": "cex", "pair": "BTCUSD", "reachable": True},
}


def source_set_gate(registry=SOURCE_REGISTRY, *, min_reachable=5,
                    min_kinds=2):
    """Does a configured venue set meet the v3 diversity target?

    Returns (ok, reasons).  At least 5 reachable venues (so 3 sane
    survive 2 failures) of at least 2 kinds (so one class of venue
    failing or being pressured is not the whole feed).  The current
    registry fails both, which is a deployment gate, not a detail.
    """
    reachable = {n: s for n, s in registry.items() if s.get("reachable")}
    kinds = {s.get("kind") for s in reachable.values()}
    reasons = []
    if len(reachable) < min_reachable:
        reasons.append(f"{len(reachable)} reachable venues, need {min_reachable}")
    if len(kinds) < min_kinds:
        reasons.append(f"venue kinds {sorted(map(str, kinds))}, need {min_kinds}")
    return not reasons, reasons

_SPOT_URLS = {
    "binance": "https://api.binance.com/api/v3/ticker/price?symbol=BTCUSDT",
    "coinbase": "https://api.coinbase.com/v2/prices/BTC-USD/spot",
    "kraken": "https://api.kraken.com/0/public/Ticker?pair=XBTUSD",
    "bitstamp": "https://www.bitstamp.net/api/v2/ticker/btcusd",
}

_CANDLE_URLS = {
    # Binance is region-blocked from this environment (see RUNBOOK.md
    # section 5), so the live bootstrap uses the other three sources.
    "kraken": "https://api.kraken.com/0/public/OHLC?pair=XBTUSD&interval=1",
    "coinbase": "https://api.exchange.coinbase.com/products/BTC-USD/candles?granularity=60",
    "bitstamp": "https://www.bitstamp.net/api/v2/ohlc/btcusd/?step=60&limit={limit}",
}


# Exchange payloads are signing inputs, so they are parsed as
# strictly as the sample file (premise check 2026-12-13): plain
# json.loads kept the last of duplicated keys -- a payload showing
# one price and settling at another -- accepted NaN/Infinity, and
# float()/int() coerced whatever followed (True -> $1.00, "nan" ->
# NaN, a float candle timestamp truncated, a repeated candle
# timestamp silently overwritten by dict() in fetch_minute_medians).
# A malformed source is a missing source (logged, 3-of-4 rule),
# never a coerced price.
#
# The transport is gated the same way (premise check 2026-12-14):
# urlopen followed redirects, so a 30x from a venue to another host
# serving a plausible BTC/USD shape attested as that venue
# (reproduced: a redirected Coinbase fetch accepted $1.00), and a
# single read() under a per-recv socket timeout let a slow-drip
# body hold the producer open far past the nominal timeout. The
# fetch now refuses redirects, requires the final URL to be exactly
# the pinned venue URL, and reads in chunks under one total
# deadline and the byte cap. None of the four venues redirects
# today (live-checked 2026-12-14: spot and candle answers are 200
# at the requested URL, at most ~57 KB), so a redirect is a missing
# source, never a followed one.
_MAX_HTTP_BYTES = 5_000_000
#: One venue's total network deadline when no slot budget says
#: otherwise.  A scheduled stress slot passes a smaller, derived
#: number (``prototype/frost/slot_deadlines.py``); this default is
#: the unhurried caller's, not the slot's.
DEFAULT_FETCH_TIMEOUT_SECONDS = 15
#: After the network deadline, a parallel fetch waits at most this
#: long for a venue thread still parsing.  Measured 2026-12-18
#: (``prototype/frost/SLOT_BUDGET.md``): an honest venue's code is
#: about 3 ms and a payload at the byte cap parses in about
#: 220 ms, three of those under one GIL about 660 ms -- one second
#: covers the measured worst parse with room, and a thread still
#: running after it is a missing source, never a slot held open.
#: The daemon thread may finish its parse in the background; its
#: answer is discarded either way.
FETCH_PARSE_ALLOWANCE_SECONDS = 1.0
#: Candle rows one answer may carry: the most minutes a caller may
#: ask for (10,080) plus the ten extra one venue is asked for.
#: Refused by length before a row is walked -- at the byte cap a
#: hostile answer holds some 166,000 rows, and walking them to
#: discover a repeated stamp was the fetcher's largest code cost.
MAX_CANDLE_ROWS = 10080 + 10
_HTTP_CHUNK_BYTES = 65_536
_PRICE_TEXT = re.compile(
    r"(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\Z")
_TIMESTAMP_TEXT = re.compile(r"[0-9]+\Z")


def _strict_json_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r} in exchange payload")
        obj[key] = value
    return obj


def _reject_json_constant(name):
    raise ValueError(f"non-finite JSON constant {name} in exchange payload")


def _finite_json_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON number {text} in exchange payload")
    return value


def _strict_json_loads(text):
    try:
        return json.loads(
            text,
            object_pairs_hook=_strict_json_object,
            parse_constant=_reject_json_constant,
            parse_float=_finite_json_float)
    except RecursionError:
        # A venue payload nested past the interpreter limit is
        # third-party bytes, not a crash: refuse by name, the
        # same conversion attest.py's loaders already make
        # (round 59; bridge.decode_record made it in round 58).
        raise ValueError("JSON nesting too deep") from None


def _bounded(values, shown=8):
    """Diagnostic rendering of a possibly hostile list: the first
    ``shown`` values and the exact total, never the whole list
    (round 75, 2026-12-31; same rule as price_consensus._bounded,
    round 74)."""
    if len(values) <= shown:
        return repr(values)
    return f"{values[:shown]} ... ({len(values)} total)"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: a venue that 30x-es elsewhere is a
    missing source, not a price from the redirect target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_venue(req, timeout):
    opener = urllib.request.build_opener(_NoRedirectHandler())
    return opener.open(req, timeout=timeout)


def _checked_fetch_timeout(timeout):
    if isinstance(timeout, bool) \
            or not isinstance(timeout, (int, float)) \
            or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"exchange fetch timeout {timeout!r} is invalid")
    return timeout


def _http_get_json(url, timeout=DEFAULT_FETCH_TIMEOUT_SECONDS):
    _checked_fetch_timeout(timeout)
    if not url.startswith("https://"):
        raise ValueError(f"exchange URL {url!r} is not HTTPS")
    req = urllib.request.Request(url, headers={"User-Agent": "satd-oracle/0.1"})
    deadline = time.monotonic() + timeout
    with _open_venue(req, timeout) as resp:
        if resp.geturl() != url:
            raise ValueError(
                f"exchange answer came from {resp.geturl()!r}, "
                f"not the pinned venue URL {url!r}")
        status = getattr(resp, "status", None)
        if status != 200:
            raise ValueError(
                f"exchange answer status {status!r} is not 200")
        headers = getattr(resp, "headers", None)
        content_type = (headers.get_content_type()
                        if headers is not None else None)
        if content_type != "application/json":
            raise ValueError(
                f"exchange answer content type {content_type!r} "
                "is not application/json")
        chunks = []
        total = 0
        read_chunk = getattr(resp, "read1", None) or resp.read
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError(
                    f"exchange payload did not finish within "
                    f"{timeout} seconds")
            # Bound this chunk's socket wait by the same deadline,
            # so one slow recv cannot overrun it by a full timeout.
            try:
                resp.fp.raw._sock.settimeout(remaining)
            except (AttributeError, OSError):
                pass
            chunk = read_chunk(_HTTP_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_HTTP_BYTES:
                raise ValueError(
                    f"exchange payload exceeds {_MAX_HTTP_BYTES} bytes")
            chunks.append(chunk)
    if time.monotonic() > deadline:
        # Bytes that finished after the deadline (a read the socket
        # timeout could not cut exactly) are late, not a head start
        # on the parse allowance.
        raise ValueError(
            f"exchange payload did not finish within {timeout} seconds")
    try:
        text = b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("exchange payload is not valid UTF-8") from None
    return _strict_json_loads(text)


def _require_dict(value, what):
    if not isinstance(value, dict):
        raise ValueError(f"{what} is not a JSON object")
    return value


def _require_list(value, what):
    if not isinstance(value, list):
        raise ValueError(f"{what} is not a JSON array")
    return value


def _candle_rows(value, what):
    rows = _require_list(value, what)
    if len(rows) > MAX_CANDLE_ROWS:
        raise ValueError(
            f"{what} carries {len(rows)} rows, more than the "
            f"{MAX_CANDLE_ROWS} any caller can ask for; refused by "
            f"length, not walked")
    return rows


def _exchange_price(value, what):
    """A finite positive USD price, in the shapes exchanges send:
    a JSON number or a plain decimal string. Bool, NaN/Infinity
    spellings, signs, whitespace, underscores, hex, and non-positive
    values refuse -- float() accepted all of them."""
    if isinstance(value, bool):
        raise ValueError(f"{what} {value!r} is not a USD price")
    if isinstance(value, (int, float)):
        price = float(value)
    elif isinstance(value, str) and len(value) <= 64 \
            and _PRICE_TEXT.fullmatch(value):
        try:
            price = float(Decimal(value))
        except (InvalidOperation, OverflowError):
            raise ValueError(
                f"{what} {value!r} is not a USD price") from None
    else:
        raise ValueError(f"{what} {value!r} is not a USD price")
    if not math.isfinite(price) or price <= 0:
        raise ValueError(f"{what} {value!r} is not a finite positive USD price")
    return price


def _exchange_timestamp(value, what):
    """A positive integer unix timestamp: a JSON integer or a plain
    decimal string (Bitstamp). Bool and float timestamps refuse --
    int() turned True into 1 and truncated 1060.9 to 1060."""
    if isinstance(value, bool):
        raise ValueError(f"{what} {value!r} is not a unix timestamp")
    if isinstance(value, int):
        ts = value
    elif isinstance(value, str) and len(value) <= 20 \
            and _TIMESTAMP_TEXT.fullmatch(value):
        ts = int(value)
    else:
        raise ValueError(f"{what} {value!r} is not a unix timestamp")
    if not 0 < ts <= 253402300799:  # 9999-12-31T23:59:59Z
        raise ValueError(f"{what} {value!r} is not a unix timestamp")
    return ts


def _kraken_result(data, what):
    data = _require_dict(data, what)
    errors = data.get("error")
    if errors:
        raise ValueError(f"{what} reports an error: {errors!r}")
    return _require_dict(data.get("result"), f"{what} result")


def fetch_spot(source):
    """Live spot BTC/USD from one source. Raises on any failure,
    including a payload that is not exactly the shape that source
    sends for BTC/USD -- the caller logs it as a missing source."""
    if source == "binance":
        data = _require_dict(_http_get_json(_SPOT_URLS[source]),
                             "binance spot payload")
        if data.get("symbol") != "BTCUSDT":
            raise ValueError(
                f"binance spot payload is for {data.get('symbol')!r}, "
                "not BTCUSDT")
        return _exchange_price(data.get("price"), "binance spot price")
    if source == "coinbase":
        data = _require_dict(_http_get_json(_SPOT_URLS[source]),
                             "coinbase spot payload")
        inner = _require_dict(data.get("data"), "coinbase spot data")
        if inner.get("base") != "BTC" or inner.get("currency") != "USD":
            raise ValueError(
                "coinbase spot payload is for "
                f"{inner.get('base')!r}/{inner.get('currency')!r}, "
                "not BTC/USD")
        return _exchange_price(inner.get("amount"), "coinbase spot price")
    if source == "kraken":
        result = _kraken_result(_http_get_json(_SPOT_URLS[source]),
                                "kraken spot payload")
        pair = _require_dict(result.get("XXBTZUSD"), "kraken XXBTZUSD ticker")
        close = _require_list(pair.get("c"), "kraken last-trade array")
        if not close:
            raise ValueError("kraken last-trade array is empty")
        return _exchange_price(close[0], "kraken spot price")
    if source == "bitstamp":
        data = _require_dict(_http_get_json(_SPOT_URLS[source]),
                             "bitstamp spot payload")
        return _exchange_price(data.get("last"), "bitstamp spot price")
    raise ValueError(f"unknown source: {source}")


def fetch_spot_all():
    """Spot price from every source.

    Returns (prices, errors): prices maps source -> USD float for the
    sources that answered; errors maps source -> error string for the
    ones that did not. A missing source is logged, not fatal (spec
    section 5.3: at least 3 of the 4 must be present).
    """
    prices, errors = {}, {}
    for source in SOURCES:
        try:
            prices[source] = fetch_spot(source)
        except Exception as exc:  # noqa: BLE001 - logged, not fatal
            errors[source] = str(exc)
    return prices, errors


def fetch_candles(source, minutes=60, now=None,
                  timeout=DEFAULT_FETCH_TIMEOUT_SECONDS):
    """Closed 1-minute candle closes for the last `minutes` minutes.

    Returns a list of (unix_ts, close_usd) sorted by time, one entry
    per minute, each stamped at its close instant. Used to bootstrap
    the TWAP sample series from public exchange history until the
    live sampler has run for an hour. Binance has no candle fetcher
    here: it is region-blocked.

    The stamp is the close instant, open + 60s, never the open time
    every venue labels the candle with (premise check 2026-12-18):
    keeping the open stamp backdated each close by a minute, so a
    signed [start, end] window held the closes observed in
    (start, end + 60], the in-progress candle's partial close
    entered as the window's last point, and freshness was judged on
    a stamp 60s older than the newest price signed. A candle whose
    close instant is still ahead of `now` -- the in-progress minute
    every feed carries, or a future-dated row -- has no close yet
    and is dropped, never sampled early; one closing exactly at
    `now` has closed and stays. A live `sample` row is stamped at
    its observation instant, so this is what makes bootstrapped and
    live rows one series. A close is still the last trade of its
    minute, not a spot sample taken at the boundary.
    """
    _checked_fetch_timeout(timeout)
    now = int(time.time()) if now is None else now
    if isinstance(minutes, bool) or not isinstance(minutes, int) \
            or not 1 <= minutes <= 10080:
        raise ValueError(f"minutes {minutes!r} is not an integer in 1..10080")
    if source == "kraken":
        result = _kraken_result(_http_get_json(_CANDLE_URLS[source], timeout=timeout),
                                "kraken candle payload")
        rows = _candle_rows(result.get("XXBTZUSD"), "kraken candle rows")
        parsed = []
        for row in rows:
            row = _require_list(row, "kraken candle row")
            if len(row) < 5:
                raise ValueError("kraken candle row has fewer than 5 fields")
            parsed.append((
                _exchange_timestamp(row[0], "kraken candle timestamp"),
                _exchange_price(row[4], "kraken candle close")))
    elif source == "coinbase":
        rows = _candle_rows(_http_get_json(_CANDLE_URLS[source], timeout=timeout),
                            "coinbase candle payload")
        # Newest first: [ts, low, high, open, close, volume].
        parsed = []
        for row in rows:
            row = _require_list(row, "coinbase candle row")
            if len(row) < 5:
                raise ValueError("coinbase candle row has fewer than 5 fields")
            parsed.append((
                _exchange_timestamp(row[0], "coinbase candle timestamp"),
                _exchange_price(row[4], "coinbase candle close")))
    elif source == "bitstamp":
        data = _require_dict(
            _http_get_json(_CANDLE_URLS[source].format(limit=minutes + 10),
                           timeout=timeout),
            "bitstamp candle payload")
        inner = _require_dict(data.get("data"), "bitstamp candle data")
        if inner.get("pair") not in (None, "BTC/USD"):
            raise ValueError(
                f"bitstamp candle payload is for {inner.get('pair')!r}, "
                "not BTC/USD")
        rows = _candle_rows(inner.get("ohlc"), "bitstamp candle rows")
        parsed = []
        for row in rows:
            row = _require_dict(row, "bitstamp candle row")
            parsed.append((
                _exchange_timestamp(row.get("timestamp"),
                                    "bitstamp candle timestamp"),
                _exchange_price(row.get("close"), "bitstamp candle close")))
    else:
        raise ValueError(f"no candle fetcher for source: {source}")
    # One timestamp carries exactly one close per source: a repeated
    # stamp used to reach fetch_minute_medians' dict() and keep
    # whichever close came last, silently.
    seen = set()
    for ts, _ in parsed:
        if ts in seen:
            raise ValueError(
                f"{source} candle payload repeats timestamp {ts}")
        seen.add(ts)
    # Payload stamps are open times; samples are closes (see the
    # docstring). Drop unclosed minutes before the slice, so
    # `minutes` counts closed candles, not rows the feed sent.
    closed = [(opened + CANDLE_SECONDS, close)
              for opened, close in parsed
              if opened + CANDLE_SECONDS <= now]
    return sorted(closed)[-minutes:]


def fetch_minute_medians(minutes=60,
                         timeout=DEFAULT_FETCH_TIMEOUT_SECONDS):
    """Per-minute median spot price for the last `minutes` minutes.

    For each minute, the median of the available sources' 1-minute
    candle closes. Returns (samples, evidence): samples is a list of
    (unix_ts, median_usd) sorted by time; evidence records, per minute,
    which sources were present. Binance is absent (region-blocked);
    the other three sources are enough for the spec's 3-of-4 rule.

    The venues are fetched in parallel, one thread each, all under
    the same total network `timeout` counted from the same start:
    a worst-case fetch costs one timeout, not one per venue
    (2026-12-18: sequentially, three venues at 15 seconds fetched
    twice permitted 90 seconds of timeouts against a stress slot's
    60-second half).  The join itself has a deadline --
    `timeout + FETCH_PARSE_ALLOWANCE_SECONDS` from the start -- so
    a venue whose name lookup or parse outruns its socket deadline
    is a missing source at a named instant, never a slot held open
    by a thread nobody can cut.  Absence keeps its old meaning
    exactly: three candle venues and `MIN_SOURCES` three, so one
    missing, late, malformed or contested venue is silence for
    that minute, never a two-venue price (the arithmetic behind
    keeping that rule is in `prototype/frost/slot_deadlines.py`).
    Results are assembled in the fixed source order, so thread
    timing cannot change a median, an evidence row or a refusal.
    """
    _checked_fetch_timeout(timeout)
    # One close cutoff for every source, taken before the fetches:
    # a minute closing mid-fetch must not be present for the
    # sources fetched after it and absent for the ones before.
    now = int(time.time())
    sources = ("kraken", "coinbase", "bitstamp")
    answers = {}

    def one_venue(source):
        try:
            answers[source] = dict(fetch_candles(
                source, minutes, now=now, timeout=timeout))
        except Exception:  # noqa: BLE001 - a missing source, by rule
            answers[source] = {}

    started = time.monotonic()
    threads = [threading.Thread(target=one_venue, args=(source,),
                                 daemon=True) for source in sources]
    for thread in threads:
        thread.start()
    join_deadline = started + timeout + FETCH_PARSE_ALLOWANCE_SECONDS
    for thread in threads:
        thread.join(max(0.0, join_deadline - time.monotonic()))
    # A thread still running at the join deadline has no answer in
    # the dict yet; if it lands one later, nobody reads it.
    by_source = {source: answers.get(source, {}) for source in sources}
    stamps = sorted({ts for rows in by_source.values() for ts in rows})
    samples, evidence = [], []
    for ts in stamps:
        present = {s: rows[ts] for s, rows in by_source.items() if ts in rows}
        if len(present) < MIN_SOURCES:
            evidence.append({"ts": ts, "sources": sorted(present), "skipped": True})
            continue
        try:
            price, kept, discarded, fallback = attested_median(present)
        except SourceDisagreementError as exc:
            # No close for this minute.  Density checks downstream
            # then refuse the window if contested minutes pile up,
            # instead of a contested median entering the TWAP.
            evidence.append({"ts": ts, "sources": sorted(present),
                             "skipped": True, "incident": str(exc)})
            continue
        samples.append((ts, price))
        evidence.append({"ts": ts, "sources": sorted(present),
                         "kept": kept, "discarded": discarded,
                         "fallback": fallback, "median": price})
    return samples, evidence


def attested_median(prices, tol=DISCARD_TOL):
    """Median + discard rule, spec section 5.2 (same math as
    `simulate.py::attested_median`, cross-checked in tests).

    `prices` maps source -> USD price. Returns
    (price, kept_sources, discarded_sources, fallback):
    the median over the survivors after discarding any source more
    than `tol` (strict) from the median of all available sources.
    Fail closed (B-12 / AUD-15, remediated 2026-12-17): if the
    discard empties the set -- the 2-2 split, two venues frozen at
    $90,000 and two honest at $63,000 -- or leaves fewer than
    `MIN_SOURCES` sane venues, this raises `SourceDisagreementError`
    and there is no price.  The old rule attested the unfiltered
    median, $76,500, +21.43% above the market, and called it a
    fallback: a price known to be contested is worse than no price,
    because no price delays a vault and a wrong price settles it.
    `fallback` is therefore always False on return; it stays in the
    tuple so stored evidence keeps one shape.
    """
    if not isinstance(prices, dict) or not prices:
        raise ValueError("at least one source price is required")
    # The median is a signing input: a NaN source used to poison it
    # silently (every comparison false, the discard kept nothing,
    # the fallback attested NaN) and a bool counted as $1.00.
    if isinstance(tol, bool) or not isinstance(tol, (int, float)) \
            or not math.isfinite(tol) or not 0 <= tol < 1:
        raise ValueError(f"discard tolerance {tol!r} is not in [0, 1)")
    for source, value in prices.items():
        if isinstance(value, bool) \
                or not isinstance(value, (int, float)) \
                or not math.isfinite(value) or value <= 0:
            raise ValueError(
                f"source {source!r} price {value!r} is not a finite "
                "positive USD price")
    values = list(prices.values())
    median = statistics.median(values)
    kept = {s: v for s, v in prices.items() if abs(v - median) / median <= tol}
    discarded = sorted(set(prices) - set(kept))
    if len(kept) < MIN_SOURCES:
        raise SourceDisagreementError(
            f"only {len(kept)} of {len(prices)} venues within "
            f"{tol:.0%} of the median {median}; refusing to attest a "
            f"contested price (kept {sorted(kept)}, "
            f"discarded {discarded})")
    return statistics.median(kept.values()), sorted(kept), discarded, False


def price_at(samples, ts):
    """Linearly interpolated price at `ts` over sorted samples.

    Clamps to the end samples outside the series. Shared by twap()
    and by the circuit-breaker reading (a), whose window-start
    price must be the price at the window start -- cmd_attest
    passed the oldest sample's price instead, which the breaker
    branch's own condition places at least one full window before
    the start, so reading (a) compared this hour's TWAP against a
    price from two or more windows back and could log a firing
    that never happened, or silence where one did (premise check
    2026-12-14). Interpolation, not a dict lookup: density allows
    a 120s gap, so no sample need sit exactly at the start.
    """
    if ts <= samples[0][0]:
        return samples[0][1]
    if ts >= samples[-1][0]:
        return samples[-1][1]
    for (t0, p0), (t1, p1) in zip(samples, samples[1:], strict=False):
        if t0 <= ts <= t1:
            if t1 == t0:
                return p1
            return p0 + (p1 - p0) * (ts - t0) / (t1 - t0)
    return samples[-1][1]


def twap(samples, start, end):
    """Time-weighted average price over [start, end] (spec section 5.2).

    `samples` is a list of (unix_ts, price_usd) sorted by time. The
    price is linearly interpolated between consecutive samples
    (trapezoid rule), so a linear move's TWAP is its midpoint — the
    section 8 vector: $90,000 -> $63,000 over one hour attests
    $76,500 exactly. Raises if the series does not cover the window.
    """
    if end <= start:
        raise ValueError("TWAP window must be non-empty")
    if not samples or samples[0][0] > start or samples[-1][0] < end:
        raise ValueError("sample series does not cover the TWAP window")

    points = [(start, price_at(samples, start))]
    points += [(ts, p) for ts, p in samples if start < ts < end]
    points.append((end, price_at(samples, end)))
    area = sum(
        (t1 - t0) * (p0 + p1) / 2
        for (t0, p0), (t1, p1) in zip(points, points[1:], strict=False)
    )
    return area / (end - start)


def require_twap_density(samples, start, end):
    """Refuse to attest a TWAP the samples do not actually support.

    Spec section 5.2 requires sampling at least once per minute
    (60+ samples in the hour). Premise check 2026-12-13: nothing
    enforced it — `twap()` interpolates linearly, so two samples an
    hour apart attested the crash-hour $76,500 exactly, and a
    25-minute hole in the middle attested $82,125, both signed as
    1-hour TWAPs with none of the window's manipulation resistance
    (whoever controls the two endpoint samples controls the price).
    Signing paths call this first; the pure `twap()` math stays
    usable for the logged 15-minute figure and the breaker.

    The sample set itself must also be unambiguous (premise check
    2026-12-13): one extra row repeating an existing timestamp at
    twice the price passed the density count — distinct stamps
    were counted, but `twap()` trapezoided through both prices —
    and moved a flat $90,000 hour to $90,750, more than one 0.5%
    CET step, from a single appended row. A repeated timestamp,
    a non-integer timestamp, or a non-finite/non-positive price
    anywhere in the signing input is refused, never coerced.
    """
    seen = set()
    for ts, price in samples:
        if isinstance(ts, bool) or not isinstance(ts, int):
            raise ValueError(f"sample timestamp {ts!r} is not an integer")
        if ts in seen:
            raise ValueError(
                f"duplicate sample timestamp {ts}: one timestamp "
                "carries exactly one median price")
        seen.add(ts)
        if (isinstance(price, bool)
                or not isinstance(price, (int, float))
                or not math.isfinite(price) or price <= 0):
            raise ValueError(
                f"sample price {price!r} at {ts} is not a finite "
                "positive USD price")
    stamps = sorted({ts for ts, _ in samples if start <= ts <= end})
    needed = (end - start) // 60
    if len(stamps) < needed:
        raise ValueError(
            f"only {len(stamps)} distinct samples in the TWAP window, "
            f"spec section 5.2 needs at least {needed} "
            f"(one per minute)")
    anchors = [start] + stamps + [end]
    worst = max(b - a for a, b in zip(anchors, anchors[1:], strict=False))
    if worst > MAX_SAMPLE_GAP_SECONDS:
        raise ValueError(
            f"sample gap of {worst}s inside the TWAP window exceeds "
            f"{MAX_SAMPLE_GAP_SECONDS}s (spec section 5.2: at least "
            f"one sample per minute)")


def round_to_cents(price_usd):
    """Round a USD price to the nearest cent, as integer cents."""
    return int(round(price_usd * 100))


def vault_id(user_pubkey33, hp_pubkey33, p0_cents, mint_cents, created_at):
    """Vault id, spec section 3: sha256(user || hp || P0 || M || created_at).

    Pubkeys are 33-byte compressed; integers are big-endian u64 — the
    same encoding as `satd-vault::VaultTerms` (cross-checked in tests).
    """
    for field, value in (("p0_cents", p0_cents),
                         ("mint_cents", mint_cents),
                         ("created_at", created_at)):
        if not isinstance(value, int) or isinstance(value, bool) \
                or not 0 <= value <= 2**64 - 1:
            raise ValueError(
                f"{field} must be a u64 integer, not {value!r}")
    h = hashlib.sha256()
    h.update(user_pubkey33)
    h.update(hp_pubkey33)
    h.update(int(p0_cents).to_bytes(8, "big"))
    h.update(int(mint_cents).to_bytes(8, "big"))
    h.update(int(created_at).to_bytes(8, "big"))
    return h.digest()


def oracle_set_id(oracle_pubkey32):
    """Phase 1 oracle-set id: sha256 of the single oracle's public key.

    Spec section 3 only requires a 32-byte hash identifying the set
    and its aggregate key; the single-signer Phase 1 set is identified
    by the hash of its one public key. A FROST set keeps the same
    field with the aggregate key's hash.
    """
    return hashlib.sha256(oracle_pubkey32).digest()


def canonical_message(attestation):
    """Canonical message bytes: JSON, keys sorted, no whitespace,
    with the `signature` field removed (spec section 5.3)."""
    unsigned = {k: v for k, v in attestation.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode()


def build_attestation(*, oracle_secret, oracle_set_id_hex, vault_id_hex,
                      attestation_type, price_cents, twap_start, twap_end,
                      sources, twap_window_seconds=TWAP_WINDOW_SECONDS):
    """Build and sign a section 5.3 attestation.

    Returns the attestation dict including the hex Schnorr signature
    over the SHA-256 of the canonical message. The caller must check
    the price domain before signing: inside the vault range for
    settlement types, strictly below the floor for `default` (the
    service refuses to sign out-of-range settlement prices — see
    `attest()`).
    """
    if attestation_type not in ATTESTATION_TYPES:
        raise ValueError(f"unknown attestation_type: {attestation_type}")
    # Never sign what the verifier must refuse (premise check
    # 2026-12-13): the spec window is fixed at 3600s for v0.1 and
    # the source rule is 3 distinct of the 4, so a non-spec window
    # or a duplicated/short source list is a caller bug, not an
    # attestation.
    if int(twap_window_seconds) != TWAP_WINDOW_SECONDS:
        raise ValueError(
            f"twap_window_seconds must be {TWAP_WINDOW_SECONDS}, "
            f"not {twap_window_seconds}")
    if int(twap_end) - int(twap_start) != TWAP_WINDOW_SECONDS:
        raise ValueError("twap window must span exactly "
                         f"{TWAP_WINDOW_SECONDS}s")
    if len(set(sources)) != len(sources) or len(set(sources)) < MIN_SOURCES:
        raise ValueError(
            f"sources must be at least {MIN_SOURCES} distinct, "
            f"not {_bounded(sorted(sources))}")
    unknown = [s for s in sources if s not in SOURCES]
    if unknown:
        raise ValueError(f"unknown sources: {_bounded(unknown)}")
    attestation = {
        "version": ATTESTATION_VERSION,
        "oracle_set_id": oracle_set_id_hex,
        "vault_id": vault_id_hex,
        "attestation_type": attestation_type,
        "price_usd_cents": int(price_cents),
        "twap_window_seconds": int(twap_window_seconds),
        "twap_start": int(twap_start),
        "twap_end": int(twap_end),
        "sources": sorted(sources),
    }
    msg_hash = hashlib.sha256(canonical_message(attestation)).digest()
    sig = schnorr_sign(oracle_secret, msg_hash)
    attestation["signature"] = sig.hex()
    return attestation


def vault_floor_cents(p0_cents):
    """The vault floor in integer cents: the CET grid's step-0 price.

    The grid price rounds half up (cet_grid_price_cents(p0, 0)), so
    the floor is (p0 + 1) // 2, not p0 // 2. The two differ exactly
    when P0 is an odd number of cents, where 0.5 * P0 falls between
    two integer prices: p0 // 2 is strictly below 0.5 * P0 and has
    no CET, while (p0 + 1) // 2 is the first price a CET settles.
    Premise check 2026-12-14: the signer and verifier both used
    p0 // 2 as the inclusive settlement floor, so at P0 = 9,000,001
    cents a settlement attestation at 4,500,000 verified clean
    although no CET exists there (attest-outcome and the ledger
    both refuse it), and a `default` attestation at the same price
    was refused as not below the floor — that cent belonged to
    neither domain, so neither settlement nor the gap-default fund
    draw could book. With the grid floor the domains partition the
    integer prices: default below it, settlement at or above it.
    """
    return (p0_cents + 1) // 2


def verify_attestation(attestation, oracle_pubkey32, p0_cents, now=None):
    """Independent verifier: the four checks of spec section 5.3.

    Returns a list of failure strings; empty means all four checks
    pass and the attestation may be used to broadcast a CET.
    1. Recompute the message hash and verify the signature against
       the oracle public key.
    2. Price inside the vault range [0.5 * P0, 2.0 * P0] — except a
       `default` attestation (spec section 7, WP6), which must attest
       a gap price strictly below the 0.5 * P0 floor: it never unlocks
       a CET, it only authorizes the insurance-fund draw. The two
       price domains are disjoint, so neither type can be replayed as
       the other.
    3. TWAP window is the spec window: exactly
       `TWAP_WINDOW_SECONDS` (3600 for v0.1, spec section 5.3),
       spanning exactly that many seconds and ending within
       10 minutes of verification. The declared window length is
       not trusted: premise check 2026-12-13, a signed 60-second
       window (a near-spot price, none of the 1-hour TWAP's
       manipulation resistance) and a signed 24-hour window (a
       day-stale average) both passed all four checks, because the
       verifier only required the span to match whatever length
       the attestation declared.
    4. At least 3 of the 4 sources present — distinct sources: the
       same premise check found one source listed three times
       passing as "3 of 4". Version 1, known type, and the ids
       are well-formed.

    Never raises on malformed input (premise check 2026-12-13):
    the ledger re-verifies recorded attestations inside status(),
    which must flag hand-edited state, never crash on it — but a
    non-object attestation raised AttributeError and unhashable
    source entries ([["coinbase"]], [None, None]) raised TypeError
    out of the verifier, freezing every ledger transition and the
    status report instead of refusing the record. Malformed is a
    failure string, like every other rejection. The field set is
    exact, as the writer emits it: an extra field is unaudited
    signed content no check here reads.
    """
    if not isinstance(attestation, dict):
        return ["attestation is not an object"]
    failures = []
    if set(attestation) != {
            "version", "oracle_set_id", "vault_id",
            "attestation_type", "price_usd_cents",
            "twap_window_seconds", "twap_start", "twap_end",
            "sources", "signature"}:
        failures.append("attestation fields are not exactly the "
                        "section 5.3 field set")
    if (not isinstance(p0_cents, int) or isinstance(p0_cents, bool)
            or p0_cents <= 0):
        failures.append("p0_cents is not a positive integer")
        p0_cents = 0
    if now is not None and (not isinstance(now, int)
                            or isinstance(now, bool)):
        failures.append("now is not an integer")
        now = 0
    now = int(time.time()) if now is None else now
    version = attestation.get("version")
    if not isinstance(version, int) or isinstance(version, bool) \
            or version != ATTESTATION_VERSION:
        failures.append(f"version {attestation.get('version')!r} is not 1")
    if attestation.get("attestation_type") not in ATTESTATION_TYPES:
        failures.append(f"unknown attestation_type {attestation.get('attestation_type')!r}")
    for field in ("oracle_set_id", "vault_id"):
        value = attestation.get(field, "")
        if not isinstance(value, str) or len(value) != 64 or any(
                c not in "0123456789abcdef" for c in value):
            failures.append(f"{field} is not 32-byte hex")
    signature = attestation.get("signature", "")
    try:
        if not isinstance(signature, str):
            raise ValueError("not a string")
        sig = bytes.fromhex(signature)
    except ValueError:
        failures.append("signature is not hex")
        sig = b""
    try:
        msg_hash = hashlib.sha256(canonical_message(attestation)).digest()
    except (TypeError, ValueError):
        failures.append("attestation is not canonical JSON")
    else:
        if not schnorr_verify(oracle_pubkey32, msg_hash, sig):
            failures.append("signature does not verify against the oracle public key")
    price = attestation.get("price_usd_cents")
    if not isinstance(price, int) or isinstance(price, bool):
        failures.append("price_usd_cents is not an integer")
    elif attestation.get("attestation_type") == "default":
        if not (0 < price < vault_floor_cents(p0_cents)):
            failures.append(
                f"default price {price} cents is not below the vault "
                f"floor {vault_floor_cents(p0_cents)} cents"
            )
    elif not (vault_floor_cents(p0_cents) <= price <= 2 * p0_cents):
        failures.append(
            f"price {price} cents outside vault range "
            f"[{vault_floor_cents(p0_cents)}, {2 * p0_cents}]"
        )
    start, end = attestation.get("twap_start"), attestation.get("twap_end")
    window = attestation.get("twap_window_seconds")
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (start, end, window)):
        failures.append("twap window fields are not integers")
    else:
        if window != TWAP_WINDOW_SECONDS:
            failures.append(
                f"twap_window_seconds is {window}, not the spec "
                f"window {TWAP_WINDOW_SECONDS}s")
        if end - start != window:
            failures.append(f"twap window spans {end - start}s, not {window}s")
        if end > now:
            failures.append("twap_end is in the future")
        if now - end > FRESHNESS_SECONDS:
            failures.append(f"twap_end is {now - end}s old, over the 10-minute freshness bound")
    sources = attestation.get("sources", [])
    if not isinstance(sources, list) or not all(
            isinstance(s, str) for s in sources):
        failures.append("sources is not a list of source names")
        sources = [s for s in sources if isinstance(s, str)] \
            if isinstance(sources, list) else []
    distinct = set(sources)
    if len(distinct) != len(sources):
        failures.append(f"duplicate sources: {_bounded(sorted(sources))}")
    if len(distinct) < MIN_SOURCES:
        failures.append(
            f"only {len(distinct)} distinct sources present, "
            f"need at least {MIN_SOURCES} of {len(SOURCES)}")
    unknown = [s for s in sources if s not in SOURCES]
    if unknown:
        failures.append(f"unknown sources: {_bounded(unknown)}")
    return failures


def breaker_reading(prev_hour_twap, this_hour_twap, window_start_price,
                    threshold=BREAKER_THRESHOLD):
    """Circuit breaker, spec section 5.4, both readings measured.

    (a) within-window: this hour's TWAP against the window-start
        price — moves half the spot move, so it needs a sustained
        spot move beyond +/-40% in the hour.
    (b) hour-over-hour: this hour's TWAP against the previous hour's
        TWAP — consecutive TWAPs differ by the full hourly move, so it
        fires at |m| > 20%, but only at the second hourly check.
    This service implements reading (b) for the mint-pause / threshold
    decision (the "20%" in the headline is reading (b)); reading (a)
    is computed and logged alongside so the two are never confused in
    an incident. Firing pauses minting and raises the threshold; it
    changes nothing about settlement itself.
    """
    move_a = this_hour_twap / window_start_price - 1
    move_b = this_hour_twap / prev_hour_twap - 1
    return {
        "reading": "hour-over-hour",
        "within_window_move_frac": move_a,
        "within_window_fires": abs(move_a) > threshold,
        "hour_over_hour_move_frac": move_b,
        "hour_over_hour_fires": abs(move_b) > threshold,
        "fires": abs(move_b) > threshold,
        "threshold": threshold,
    }


def latest_full_window(samples, window_seconds=TWAP_WINDOW_SECONDS):
    """Latest window of `window_seconds` fully covered by per-minute samples.

    Returns (start, end, window_samples) with one sample per minute,
    or None when no fully covered window exists. Exchange candle
    histories rarely line up perfectly at the edges (one source lags
    a few minutes), so the service takes the latest window that is
    actually covered instead of assuming the last candle is complete.
    """
    if not samples:
        return None
    step = 60
    needed = window_seconds // step + 1
    by_ts = {ts: price for ts, price in samples}
    latest = samples[-1][0]
    # The window must end on a minute boundary present in the series.
    end = latest - (latest % step)
    if needed <= 0:
        # Degenerate window (window_seconds < 0): the grid is empty,
        # so with needed == 0 the scan's first candidate already
        # matches, and with needed < 0 no length can ever match --
        # exactly what the minute-by-minute scan below would find.
        if needed < 0:
            return None
        start = end - window_seconds
        if start >= samples[0][0]:
            return start, end, []
        return None
    # Scan candidate starts, not the timestamp span (2026-12-31):
    # stepping `end` back one minute at a time made the work
    # proportional to (latest - first) / 60, which the number of
    # samples does not bound -- two venue samples ~11 years apart
    # took 23 s of window building before answering None. A fully
    # covered window's start is itself a sample on the scan's grid
    # phase, so the candidates are exactly the present timestamps
    # with (end - window_seconds - ts) % step == 0 inside the scan's
    # bounds, tried latest first; the first full candidate is the
    # same window the minute-by-minute scan would return, and the
    # work is bounded by the samples actually present.
    first = samples[0][0]
    latest_start = end - window_seconds
    # A window is full exactly when `needed` consecutive grid
    # timestamps are present, so scan the present timestamps once
    # instead of building the grid per candidate start: building it
    # per candidate cost candidates x window steps -- a gappy
    # 60k-minute history under a 10 h window took ~6 s to answer
    # None (2026-12-31). The latest full window ends at the last
    # timestamp of the latest run of at least `needed` consecutive
    # grid points whose start is a candidate (phase-aligned with
    # `latest_start`, at or after `first`); that is the same window
    # the candidate scan returns, and the work is linear in the
    # samples present.
    best_start = None
    run = 0
    prev = None
    for ts in sorted(by_ts):
        if ts < first or ts > end or (latest_start - ts) % step:
            continue
        run = run + 1 if prev is not None and ts - prev == step else 1
        prev = ts
        if run >= needed:
            start = ts - window_seconds
            if start >= first:
                best_start = start
    if best_start is None:
        return None
    window = [(ts, by_ts[ts])
              for ts in range(best_start,
                              best_start + window_seconds + 1, step)]
    return best_start, best_start + window_seconds, window


def oracle_pubkey_hex(secret):
    return pubkey_from_secret(secret).hex()


# --- DLC outcome attestation (spec section 4.2, WP3/WP5 join) ---
#
# The section 5.3 attestation above is price evidence. What actually
# unlocks a CET is the outcome attestation: before funding, this
# service announces a fresh event nonce point R for the vault; the
# parties adaptor-sign every CET under T(m) = R + e(m)*P for its
# price step m; at settlement the service publishes its BIP340
# signature over the outcome message of the nearest step, and that
# signature's scalar s (s*G = T(m)) adapts exactly that step's CET.
# The oracle secret is never revealed, and no other step adapts.
# Everything here mirrors `satd-vault/src/oracle.rs` and
# `satd-vault/src/cet.rs` byte for byte (cross-checked in tests
# against a vector generated by the Rust crate).

CET_COUNT = 301
CET_STEP_BPS = 50
RANGE_MIN_BPS = 5000
RANGE_MAX_BPS = 20000


def cet_grid_price_cents(p0_cents, step):
    """Grid price of CET `step` in cents, round-half-up — the same
    formula as `satd-vault::cet::cet_payout`."""
    if not 0 <= step < CET_COUNT:
        raise ValueError(f"CET step {step} outside 0..{CET_COUNT - 1}")
    price_bps = RANGE_MIN_BPS + step * CET_STEP_BPS
    return (int(p0_cents) * price_bps + 5000) // 10000


def nearest_cet_step(price_cents, p0_cents):
    """The CET step that settles `price_cents`, or None outside the grid.

    Direct selection in integer cents (AUD-12), replacing the double
    rounding price -> bps -> step, which moved every boundary up to
    0.5 bp of P0 below the midpoint -- at P0 = $90,000 step 101 fired
    at $90,220.50 instead of the $90,225.00 midpoint, a systematic
    transfer in one direction, not noise.  The rule, stated so the
    Rust vault can implement it byte for byte:

    * grid price g(k) = (P0 * (5000 + 50k) + 5000) // 10000,
      k in 0..300 (unchanged);
    * price outside [g(0), g(300)] has no CET (unchanged, strict);
    * otherwise k minimises the exact integer distance
      |price * 10000 - P0 * (5000 + 50k)| -- the rational grid
      price, not the cent-rounded g(k), so no rounding enters the
      comparison at all (identical to the Rust vault's
      `cet::nearest_step`);
    * an exact midpoint tie (at most two consecutive minimisers)
      goes to the even k -- round-half-to-even, so exact midpoints
      do not all pay the same side.

    Scanning 301 steps is deliberate: it is trivially identical in
    every language, where a closed form invites the next rounding
    bug at a boundary.
    """
    price_cents, p0_cents = int(price_cents), int(p0_cents)
    grid = [cet_grid_price_cents(p0_cents, k) for k in range(CET_COUNT)]
    if price_cents < grid[0] or price_cents > grid[-1]:
        return None
    distances = [abs(price_cents * 10000 - p0_cents * (5000 + 50 * k))
                 for k in range(CET_COUNT)]
    best = min(distances)
    minimisers = [k for k, d in enumerate(distances) if d == best]
    even = [k for k in minimisers if k % 2 == 0]
    return even[0] if even else minimisers[0]


def outcome_message(vault_id_bytes, step):
    """Outcome message for one CET, spec section 4.2:
    SHA-256("SATD-DLC-OUTCOME-v1" || vault_id || step_be32 ||
    price_bps_be32). Binding the vault id means an attestation for
    one vault adapts no CET of another vault at the same price."""
    if len(vault_id_bytes) != 32:
        raise ValueError("vault_id must be 32 bytes")
    if not 0 <= step < CET_COUNT:
        raise ValueError(f"CET step {step} outside 0..{CET_COUNT - 1}")
    price_bps = RANGE_MIN_BPS + step * CET_STEP_BPS
    h = hashlib.sha256()
    h.update(b"SATD-DLC-OUTCOME-v1")
    h.update(vault_id_bytes)
    h.update(int(step).to_bytes(4, "big"))
    h.update(int(price_bps).to_bytes(4, "big"))
    return h.digest()


def announce_event(oracle_secret, vault_id_bytes, nonce_secret):
    """Public announcement for one vault event: the oracle x-only
    key plus the fresh event nonce point R, bound to the vault id.
    Published before funding; the parties derive every CET's
    adaptor point from it. The nonce secret stays with the oracle
    and is never part of the announcement."""
    if len(vault_id_bytes) != 32:
        raise ValueError("vault_id must be 32 bytes")
    oracle_pubkey = pubkey_from_secret(oracle_secret)
    nonce_point = pubkey_from_secret(nonce_secret)
    # Premise check 2026-12-15: R == P was accepted here (and by
    # the verifier below) while the Rust side refuses it
    # (tx.rs check_announcement). With R == P the published
    # scalar is s = d'*(1+e), so anyone recovers the oracle's
    # effective secret as s/(1+e) — every future vault on this
    # key is compromised. Comparing x-only points also catches
    # the negated secret n-d, which has the same x-only key.
    if nonce_point == oracle_pubkey:
        raise ValueError(
            "event nonce point equals the oracle key; attesting "
            "under it would leak the oracle secret")
    return {
        "version": ATTESTATION_VERSION,
        "vault_id": vault_id_bytes.hex(),
        "oracle_pubkey": oracle_pubkey.hex(),
        "nonce_point": nonce_point.hex(),
    }


def attest_outcome(*, oracle_secret, nonce_secret, vault_id_bytes,
                   price_cents, p0_cents):
    """Attest the outcome for an attested price: the nearest CET
    step's outcome message, signed with the announced nonce.

    Returns the outcome attestation dict. Its signature scalar is
    the adaptation secret for that step's CET (and no other). The
    caller owns nonce discipline: attest at most one outcome per
    announced nonce, or the oracle secret leaks (`attest.py`
    enforces this by burning the event before releasing the
    signature). Refuses a price with no CET (outside the grid).
    """
    step = nearest_cet_step(price_cents, p0_cents)
    if step is None:
        raise ValueError(
            f"price {price_cents} cents has no CET for P0 {p0_cents} "
            f"cents (grid {cet_grid_price_cents(p0_cents, 0)}.."
            f"{cet_grid_price_cents(p0_cents, CET_COUNT - 1)})"
        )
    announcement = announce_event(oracle_secret, vault_id_bytes, nonce_secret)
    message = outcome_message(vault_id_bytes, step)
    sig = schnorr_sign_with_nonce(oracle_secret, nonce_secret, message)
    return {
        "version": ATTESTATION_VERSION,
        "vault_id": vault_id_bytes.hex(),
        "oracle_pubkey": announcement["oracle_pubkey"],
        "nonce_point": announcement["nonce_point"],
        "attested_price_usd_cents": int(price_cents),
        "p0_usd_cents": int(p0_cents),
        "cet_step": step,
        "price_bps": RANGE_MIN_BPS + step * CET_STEP_BPS,
        "grid_price_usd_cents": cet_grid_price_cents(p0_cents, step),
        "outcome_message": message.hex(),
        "signature": sig.hex(),
        "adaptation_secret": sig[32:].hex(),
    }


def verify_outcome_attestation(outcome, announcement, p0_cents):
    """Independent check of an outcome attestation against the
    pre-funding announcement. Returns failure strings; empty means
    the signature adapts exactly the CET step it claims:

    1. Vault, oracle key and nonce point match the announcement
       (an attestation under any other nonce adapts nothing the
       parties pre-signed).
    2. The step is the nearest grid step of the attested price.
    3. The outcome message recomputes from vault id and step.
    4. The signature is a valid BIP340 signature over that message
       under the oracle key, its R is the announced nonce, and its
       scalar s satisfies s*G == T(m), the outcome adaptor point.
    """
    # Never raises on malformed input, same rule as
    # verify_attestation: a non-object outcome/announcement raised
    # AttributeError instead of refusing.
    if not isinstance(outcome, dict):
        return ["outcome attestation is not an object"]
    if not isinstance(announcement, dict):
        return ["announcement is not an object"]
    failures = []
    if set(outcome) != {
            "version", "vault_id", "oracle_pubkey", "nonce_point",
            "attested_price_usd_cents", "p0_usd_cents", "cet_step",
            "price_bps", "grid_price_usd_cents", "outcome_message",
            "signature", "adaptation_secret"}:
        failures.append("outcome fields are not exactly the "
                        "attested field set")
    if set(announcement) != {"version", "vault_id",
                             "oracle_pubkey", "nonce_point"}:
        failures.append("announcement fields are not exactly the "
                        "announced field set")
    for label, record in (("outcome", outcome),
                          ("announcement", announcement)):
        version = record.get("version")
        if not isinstance(version, int) or isinstance(version, bool) \
                or version != ATTESTATION_VERSION:
            failures.append(f"{label} version is not 1")
    if (not isinstance(p0_cents, int) or isinstance(p0_cents, bool)
            or p0_cents <= 0):
        failures.append("p0_cents is not a positive integer")
        p0_cents = 0
    if outcome.get("p0_usd_cents") != p0_cents:
        failures.append("p0_usd_cents does not match the vault P0")
    for field in ("vault_id", "oracle_pubkey", "nonce_point"):
        if outcome.get(field) != announcement.get(field):
            failures.append(f"{field} does not match the announcement")
    try:
        vault_id_bytes = bytes.fromhex(outcome.get("vault_id", ""))
        step = outcome.get("cet_step")
        price = outcome.get("attested_price_usd_cents")
        if not isinstance(step, int) or isinstance(step, bool):
            failures.append("cet_step is not an integer")
            step = None
        if not isinstance(price, int) or isinstance(price, bool):
            failures.append("attested_price_usd_cents is not an integer")
        elif step is not None and nearest_cet_step(price, p0_cents) != step:
            failures.append(
                f"cet_step {step} is not the nearest step of price {price}"
            )
        if step is not None:
            if outcome.get("price_bps") != RANGE_MIN_BPS + step * CET_STEP_BPS:
                failures.append("price_bps does not match cet_step")
            if outcome.get("grid_price_usd_cents") != cet_grid_price_cents(
                p0_cents, step
            ):
                failures.append("grid_price_usd_cents does not match cet_step")
            message = outcome_message(vault_id_bytes, step)
            if outcome.get("outcome_message") != message.hex():
                failures.append("outcome_message does not recompute")
            oracle_pub = bytes.fromhex(outcome.get("oracle_pubkey", ""))
            nonce_xonly = bytes.fromhex(outcome.get("nonce_point", ""))
            # R == P leaks the oracle secret from the published
            # scalar (see announce_event); the independent
            # verifier must not approve what announce refuses.
            # Parsed bytes, so an uppercase spelling cannot slip.
            if nonce_xonly == oracle_pub:
                failures.append(
                    "nonce point equals the oracle key; the "
                    "published scalar leaks the oracle secret")
            sig = bytes.fromhex(outcome.get("signature", ""))
            if len(sig) != 64:
                failures.append("signature is not 64 bytes")
            else:
                if sig[:32] != nonce_xonly:
                    failures.append("signature R is not the announced nonce")
                if not schnorr_verify(oracle_pub, message, sig):
                    failures.append(
                        "signature does not verify over the outcome message"
                    )
                if outcome.get("adaptation_secret") != sig[32:].hex():
                    failures.append("adaptation_secret is not the signature scalar")
                if scalar_point_compressed(sig[32:]) != adaptor_point(
                    oracle_pub, nonce_xonly, message
                ):
                    failures.append("s*G is not the outcome adaptor point T(m)")
    except (ValueError, TypeError) as exc:
        failures.append(f"malformed outcome attestation: {exc}")
    return failures

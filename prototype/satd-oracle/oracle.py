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
import statistics
import time
import urllib.error
import urllib.request

from bip340 import pubkey_from_secret, schnorr_sign, schnorr_verify

SOURCES = ("binance", "coinbase", "kraken", "bitstamp")
MIN_SOURCES = 3  # spec section 5.3: at least 3 of the 4 must be present.
DISCARD_TOL = 0.01  # discard a source more than 1% from the median.
TWAP_WINDOW_SECONDS = 3600  # 1 hour, spec section 5.3.
FRESHNESS_SECONDS = 600  # TWAP window must end within 10 min of signing.
ATTESTATION_VERSION = 1
ATTESTATION_TYPES = ("settlement", "roll_check", "maturity", "default")
BREAKER_THRESHOLD = 0.20  # spec section 5.4, strict `>`.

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


def _http_get_json(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "satd-oracle/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_spot(source):
    """Live spot BTC/USD from one source. Raises on any failure."""
    if source == "binance":
        data = _http_get_json(_SPOT_URLS[source])
        return float(data["price"])
    if source == "coinbase":
        data = _http_get_json(_SPOT_URLS[source])
        return float(data["data"]["amount"])
    if source == "kraken":
        data = _http_get_json(_SPOT_URLS[source])
        return float(data["result"]["XXBTZUSD"]["c"][0])
    if source == "bitstamp":
        data = _http_get_json(_SPOT_URLS[source])
        return float(data["last"])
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


def fetch_candles(source, minutes=60):
    """1-minute candle closes for the last `minutes` minutes.

    Returns a list of (unix_ts, close_usd) sorted by time, one entry
    per minute. Used to bootstrap the TWAP sample series from public
    exchange history until the live sampler has run for an hour.
    Binance has no candle fetcher here: it is region-blocked.
    """
    if source == "kraken":
        data = _http_get_json(_CANDLE_URLS[source])
        rows = data["result"]["XXBTZUSD"]
        return sorted((int(r[0]), float(r[4])) for r in rows)[-minutes:]
    if source == "coinbase":
        data = _http_get_json(_CANDLE_URLS[source])
        # Newest first: [ts, low, high, open, close, volume].
        return sorted((int(r[0]), float(r[4])) for r in data)[-minutes:]
    if source == "bitstamp":
        data = _http_get_json(_CANDLE_URLS[source].format(limit=minutes + 10))
        rows = data["data"]["ohlc"]
        return sorted((int(r["timestamp"]), float(r["close"])) for r in rows)[-minutes:]
    raise ValueError(f"no candle fetcher for source: {source}")


def fetch_minute_medians(minutes=60):
    """Per-minute median spot price for the last `minutes` minutes.

    For each minute, the median of the available sources' 1-minute
    candle closes. Returns (samples, evidence): samples is a list of
    (unix_ts, median_usd) sorted by time; evidence records, per minute,
    which sources were present. Binance is absent (region-blocked);
    the other three sources are enough for the spec's 3-of-4 rule.
    """
    by_source = {}
    for source in ("kraken", "coinbase", "bitstamp"):
        try:
            by_source[source] = dict(fetch_candles(source, minutes))
        except Exception as exc:  # noqa: BLE001 - logged, not fatal
            by_source[source] = {}
    stamps = sorted({ts for rows in by_source.values() for ts in rows})
    samples, evidence = [], []
    for ts in stamps:
        present = {s: rows[ts] for s, rows in by_source.items() if ts in rows}
        if len(present) < MIN_SOURCES:
            evidence.append({"ts": ts, "sources": sorted(present), "skipped": True})
            continue
        price, _, _, _ = attested_median(present)
        samples.append((ts, price))
        evidence.append({"ts": ts, "sources": sorted(present), "median": price})
    return samples, evidence


def attested_median(prices, tol=DISCARD_TOL):
    """Median + discard rule, spec section 5.2 (same math as
    `simulate.py::attested_median`, cross-checked in tests).

    `prices` maps source -> USD price. Returns
    (price, kept_sources, discarded_sources, fallback):
    the median over the survivors after discarding any source more
    than `tol` (strict) from the median of all available sources.
    If the discard empties the set, the price falls back to the
    unfiltered median and `fallback` is True — the caller must log
    that, not treat it as a clean round.
    """
    if not prices:
        raise ValueError("at least one source price is required")
    values = list(prices.values())
    median = statistics.median(values)
    kept = {s: v for s, v in prices.items() if abs(v - median) / median <= tol}
    discarded = sorted(set(prices) - set(kept))
    if not kept:
        return median, [], discarded, True
    return statistics.median(kept.values()), sorted(kept), discarded, False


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

    def price_at(ts):
        if ts <= samples[0][0]:
            return samples[0][1]
        if ts >= samples[-1][0]:
            return samples[-1][1]
        for (t0, p0), (t1, p1) in zip(samples, samples[1:]):
            if t0 <= ts <= t1:
                if t1 == t0:
                    return p1
                return p0 + (p1 - p0) * (ts - t0) / (t1 - t0)
        return samples[-1][1]

    points = [(start, price_at(start))]
    points += [(ts, p) for ts, p in samples if start < ts < end]
    points.append((end, price_at(end)))
    area = sum(
        (t1 - t0) * (p0 + p1) / 2
        for (t0, p0), (t1, p1) in zip(points, points[1:])
    )
    return area / (end - start)


def round_to_cents(price_usd):
    """Round a USD price to the nearest cent, as integer cents."""
    return int(round(price_usd * 100))


def vault_id(user_pubkey33, hp_pubkey33, p0_cents, mint_cents, created_at):
    """Vault id, spec section 3: sha256(user || hp || P0 || M || created_at).

    Pubkeys are 33-byte compressed; integers are big-endian u64 — the
    same encoding as `satd-vault::VaultTerms` (cross-checked in tests).
    """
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
    3. TWAP window fresh: ends within 10 minutes of verification and
       spans exactly `twap_window_seconds`.
    4. At least 3 of the 4 sources present, version 1, known type,
       and the ids are well-formed.
    """
    failures = []
    now = int(time.time()) if now is None else int(now)
    if attestation.get("version") != ATTESTATION_VERSION:
        failures.append(f"version {attestation.get('version')!r} is not 1")
    if attestation.get("attestation_type") not in ATTESTATION_TYPES:
        failures.append(f"unknown attestation_type {attestation.get('attestation_type')!r}")
    for field in ("oracle_set_id", "vault_id"):
        value = attestation.get(field, "")
        if not isinstance(value, str) or len(value) != 64:
            failures.append(f"{field} is not 32-byte hex")
    try:
        sig = bytes.fromhex(attestation.get("signature", ""))
    except ValueError:
        failures.append("signature is not hex")
        sig = b""
    if not failures or "signature is not hex" not in failures:
        msg_hash = hashlib.sha256(canonical_message(attestation)).digest()
        if not schnorr_verify(oracle_pubkey32, msg_hash, sig):
            failures.append("signature does not verify against the oracle public key")
    price = attestation.get("price_usd_cents")
    if not isinstance(price, int) or isinstance(price, bool):
        failures.append("price_usd_cents is not an integer")
    elif attestation.get("attestation_type") == "default":
        if not (0 < price < p0_cents // 2):
            failures.append(
                f"default price {price} cents is not below the vault "
                f"floor {p0_cents // 2} cents"
            )
    elif not (p0_cents // 2 <= price <= 2 * p0_cents):
        failures.append(
            f"price {price} cents outside vault range "
            f"[{p0_cents // 2}, {2 * p0_cents}]"
        )
    start, end = attestation.get("twap_start"), attestation.get("twap_end")
    window = attestation.get("twap_window_seconds")
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (start, end, window)):
        failures.append("twap window fields are not integers")
    else:
        if end - start != window:
            failures.append(f"twap window spans {end - start}s, not {window}s")
        if end > now:
            failures.append("twap_end is in the future")
        if now - end > FRESHNESS_SECONDS:
            failures.append(f"twap_end is {now - end}s old, over the 10-minute freshness bound")
    sources = attestation.get("sources", [])
    if not isinstance(sources, list) or len(sources) < MIN_SOURCES:
        failures.append(f"only {len(sources) if isinstance(sources, list) else 0} sources present, need at least 3")
    unknown = [s for s in sources if s not in SOURCES] if isinstance(sources, list) else []
    if unknown:
        failures.append(f"unknown sources: {unknown}")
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
    while end - window_seconds >= samples[0][0]:
        start = end - window_seconds
        window = [(ts, by_ts[ts]) for ts in range(start, end + 1, step)
                  if ts in by_ts]
        if len(window) == needed:
            return start, end, window
        end -= step
    return None


def oracle_pubkey_hex(secret):
    return pubkey_from_secret(secret).hex()

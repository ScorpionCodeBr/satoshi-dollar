#!/usr/bin/env python3
"""Collect March 2020 one-minute closes for the hourly TWAP backtest.

Item 8 owed the design's own price, not one venue's 4h closes:
DLC_ORACLE_SPEC.md section 5.2 attests a one-hour TWAP of a
four-source median sampled at least once per minute (15 minutes in a
stress hour, DECISIONS.md section 3). An hourly bar cannot
reconstruct that -- a close is one print, an OHLC average is an
invented weighting -- so this collects the minute closes of March
2020 only, from the public endpoints the repository already uses
(sources A-D in prose; the exact endpoint constants below are code,
because code has to call something real), plus the single preceding
hour the first March attestation needs for its boundary sample and
its hour-over-hour breaker reference. Nothing else is downloaded.

Source C is probed, not assumed: its public candle endpoint answers
a request for March 2020 with only its most recent candles (recorded
in the manifest, at both one-minute and one-hour intervals), so no
March 2020 candle is obtainable from the endpoint this repository
uses. That is a statement about that endpoint at collection time,
not about every archive that might exist. The other three sources
meet the spec's three-of-four minimum, with the robustness cost the
backtest record names: with three present, one source more than 1%
from the median leaves fewer than three agreeing and the minute
fails closed, where a fourth source might have carried it.

Prices are stored as the exact strings (or exact JSON number text)
the sources returned. Missing minutes stay empty and are declared by
exact open time in the manifest; nothing is filled or interpolated
here. Public historical market data only: no account, no key, no
trading. This is a network file, not run by the backtest or the
tests, and it refuses to overwrite a committed snapshot unless
--force is passed.

Usage:  python3 prototype/backtest/collect_twap_2020_03.py [--force]
"""
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
OUT_CSV = "btc_1m_closes_2020_03.csv"
OUT_MANIFEST = "PROVENANCE_TWAP_2020_03.json"
COLUMNS = ["open_time_s", "source_a_close_usdt", "source_b_close_usd",
           "source_d_close_usd"]

MARCH_START_S = 1_583_020_800       # 2020-03-01 00:00:00 UTC
APRIL_START_S = 1_585_699_200       # 2020-04-01 00:00:00 UTC
# The preceding hour (2020-02-29 23:00-24:00 UTC) needs the sample at
# its start, which is the close of the 22:59 bar. Opens therefore run
# from that bar to the last March bar (2020-03-31 23:59 UTC).
FIRST_OPEN_S = MARCH_START_S - 3660
LAST_OPEN_S = APRIL_START_S - 60
STEP_S = 60

# Exact public endpoints. Source A is the market-data host the pinned
# 4h snapshot came from (SOURCE_A_KLINES_ENDPOINT in
# historical_backtest.py, here at one minute); B, C and D are the
# candle endpoints of prototype/satd-oracle/oracle.py.
SOURCE_A_ENDPOINT = ("https://data-api.binance.vision/api/v3/klines"
                     "?symbol=BTCUSDT&interval=1m")
SOURCE_B_ENDPOINT = ("https://api.exchange.coinbase.com/products/"
                     "BTC-USD/candles?granularity=60")
SOURCE_C_ENDPOINT = "https://api.kraken.com/0/public/OHLC?pair=XBTUSD"
SOURCE_D_ENDPOINT = "https://www.bitstamp.net/api/v2/ohlc/btcusd/?step=60"


def _get_json(url, attempts=4):
    """One public GET, exact number text preserved, polite retries.

    parse_float=str keeps a JSON number's own text, so a stored close
    is what the source printed, never a float's repr of it.
    """
    last = None
    for attempt in range(attempts):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "satd-backtest/0.1"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                if resp.status != 200:
                    raise ValueError(f"status {resp.status} for {url}")
                return json.loads(resp.read().decode(), parse_float=str)
        except (urllib.error.URLError, TimeoutError, ValueError,
                RecursionError) as exc:
            # RecursionError included, measured 2026-12-31: a source
            # page nested 16,000 deep escaped as a raw RecursionError
            # instead of this fetcher's named fetch-failed refusal.
            # A 429 is the source saying stop: a hard stop for that
            # source, never retried, in this or any later round.
            if getattr(exc, "code", None) == 429:
                raise RuntimeError(
                    f"rate limited (429), hard stop, not retried: {url}")
            last = exc
            if attempt + 1 < attempts:
                time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"fetch failed after {attempts} attempts: "
                       f"{url}: {last}")


def _keep(bars, open_s, close_text):
    if not FIRST_OPEN_S <= open_s <= LAST_OPEN_S or open_s % STEP_S:
        return
    if open_s in bars and bars[open_s] != close_text:
        raise ValueError(f"conflicting closes for minute {open_s}: "
                         f"{bars[open_s]!r} vs {close_text!r}")
    bars[open_s] = close_text


def fetch_source_a():
    bars, cursor, requests = {}, FIRST_OPEN_S, 0
    while cursor <= LAST_OPEN_S:
        url = (f"{SOURCE_A_ENDPOINT}&startTime={cursor * 1000}"
               f"&endTime={(LAST_OPEN_S + STEP_S) * 1000 - 1}&limit=1000")
        page = _get_json(url)
        requests += 1
        if not page:
            break
        for k in page:
            _keep(bars, int(k[0]) // 1000, str(k[4]))
        nxt = max(int(k[0]) for k in page) // 1000 + STEP_S
        if nxt <= cursor:
            raise ValueError("source A pagination did not advance")
        cursor = nxt
        time.sleep(0.15)
    return bars, requests


def fetch_source_b():
    # At most 300 candles per answer; ask for 300 opens at a time.
    # Rows are newest first: [ts, low, high, open, close, volume],
    # and the end instant's own bar is included when it exists.
    bars, cursor, requests = {}, FIRST_OPEN_S, 0
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    while cursor <= LAST_OPEN_S:
        end = min(cursor + 299 * STEP_S, LAST_OPEN_S)
        start_text = datetime.fromtimestamp(cursor, timezone.utc).strftime(fmt)
        end_text = datetime.fromtimestamp(end, timezone.utc).strftime(fmt)
        page = _get_json(f"{SOURCE_B_ENDPOINT}&start={start_text}"
                         f"&end={end_text}")
        requests += 1
        for row in page:
            _keep(bars, int(row[0]), str(row[4]))
        cursor = end + STEP_S
        time.sleep(0.15)
    return bars, requests


def fetch_source_d():
    bars, cursor, requests = {}, FIRST_OPEN_S, 0
    while cursor <= LAST_OPEN_S:
        page = _get_json(f"{SOURCE_D_ENDPOINT}&limit=1000&start={cursor}")
        requests += 1
        rows = page["data"]["ohlc"]
        if page["data"].get("pair") not in (None, "BTC/USD"):
            raise ValueError(f"source D answered for "
                             f"{page['data'].get('pair')!r}, not BTC/USD")
        if not rows:
            break
        for row in rows:
            _keep(bars, int(row["timestamp"]), str(row["close"]))
        nxt = max(int(r["timestamp"]) for r in rows) + STEP_S
        if nxt <= cursor:
            raise ValueError("source D pagination did not advance")
        cursor = nxt
        time.sleep(0.15)
    return bars, requests


def probe_source_c():
    """What source C's endpoint actually answers for March 2020.

    Recorded, never repaired: if a later collection finds March 2020
    candles there, this probe shows it and the snapshot must be
    re-collected with four sources instead of quoting this one.
    """
    probes = []
    for interval in (1, 60):
        data = _get_json(f"{SOURCE_C_ENDPOINT}&interval={interval}"
                         f"&since={MARCH_START_S}")
        rows = data["result"]["XXBTZUSD"]
        stamps = [int(r[0]) for r in rows]
        probes.append({
            "interval_minutes": interval,
            "requested_since_s": MARCH_START_S,
            "rows_returned": len(rows),
            "first_open_s": min(stamps) if stamps else None,
            "last_open_s": max(stamps) if stamps else None,
            "march_2020_rows": sum(MARCH_START_S <= t < APRIL_START_S
                                   for t in stamps),
            "errors": data.get("error", []),
        })
        time.sleep(0.3)
    return probes


def main():
    if (DATA / OUT_CSV).exists() and "--force" not in sys.argv[1:]:
        raise SystemExit(f"{OUT_CSV} already exists; a committed "
                         f"snapshot is not silently replaced "
                         f"(--force to re-collect)")
    fetch_instant = datetime.now(timezone.utc)
    probes = probe_source_c()
    if any(p["march_2020_rows"] for p in probes):
        raise SystemExit("source C now returns March 2020 candles; "
                         "extend this collector to four sources "
                         "instead of writing a three-source snapshot")
    series, requests = {}, {}
    for label, fetch in (("A", fetch_source_a), ("B", fetch_source_b),
                         ("D", fetch_source_d)):
        series[label], requests[label] = fetch()
        print(f"source {label}: {len(series[label])} minutes, "
              f"{requests[label]} requests")
    grid = list(range(FIRST_OPEN_S, LAST_OPEN_S + STEP_S, STEP_S))
    missing = {label: [t for t in grid if t not in series[label]]
               for label in series}
    lines = [",".join(COLUMNS)] + [
        f"{t},{series['A'].get(t, '')},{series['B'].get(t, '')},"
        f"{series['D'].get(t, '')}" for t in grid]
    raw = ("\n".join(lines) + "\n").encode()
    (DATA / OUT_CSV).write_bytes(raw)
    manifest = {
        "april_start_s": APRIL_START_S,
        "collect_code": "../collect_twap_2020_03.py",
        "collected_utc": fetch_instant.strftime("%Y-%m-%d"),
        "collection_rule": (
            "public one-minute candle closes for March 2020 UTC plus "
            "the preceding hour and its boundary bar (opens "
            "2020-02-29 22:59 to 2020-03-31 23:59 UTC), paginated "
            "within each endpoint's page limit, deduplicated by open "
            "time with conflicting closes refused, no filling, no "
            "interpolation; closes stored as the exact strings or "
            "exact JSON number text the sources returned; a missing "
            "minute is an empty field declared by exact open time "
            "below, never a repaired price"),
        "columns": COLUMNS,
        "declared_missing_open_s": missing,
        "endpoint_constants": {
            "A": "SOURCE_A_ENDPOINT in ../collect_twap_2020_03.py",
            "B": "SOURCE_B_ENDPOINT in ../collect_twap_2020_03.py",
            "C": "SOURCE_C_ENDPOINT in ../collect_twap_2020_03.py",
            "D": "SOURCE_D_ENDPOINT in ../collect_twap_2020_03.py"},
        "fetch_instant_utc": fetch_instant.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "field": "close",
        "file": OUT_CSV,
        "first_open_s": FIRST_OPEN_S,
        "interval": "1m",
        "last_open_s": LAST_OPEN_S,
        "march_start_s": MARCH_START_S,
        "notes": (
            "Three of the design's four sources: A is USDT-quoted, "
            "B and D are USD-quoted, exactly as the oracle prototype "
            "configures them. Source C's public candle endpoint "
            "answered a March 2020 request with only its most recent "
            "candles (source_c_probe), so this snapshot is not a "
            "four-source price and must never be quoted as one; three "
            "present sources meet the spec minimum, but one source "
            "more than 1% from the median then leaves fewer than "
            "three agreeing and the minute fails closed. A candle "
            "close is the last trade of its minute, not a spot sample "
            "taken at the boundary. Redistribution terms for these "
            "public endpoints have not been reviewed here."),
        "pairs": {"A": "BTCUSDT", "B": "BTC-USD", "C": "XBTUSD",
                  "D": "BTC/USD"},
        "requests": requests,
        "rows": len(grid),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "source_c_probe": probes,
        "source_labels": ["A", "B", "D"],
        "step_s": STEP_S,
    }
    (DATA / OUT_MANIFEST).write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"wrote {OUT_CSV}: {len(grid)} grid minutes, missing "
          f"{ {k: len(v) for k, v in missing.items()} }, "
          f"sha256 {manifest['sha256']}")


if __name__ == "__main__":
    main()

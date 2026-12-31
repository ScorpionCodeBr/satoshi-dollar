#!/usr/bin/env python3
"""Collect the OHLC twin of the pinned 4h close series. One-shot, gated.

Item 8 owed intra-bar extremes: 4h closes cannot say whether the 0.5x
floor was touched inside a bar. This script fetches open/high/low/close
for EXACTLY the bars the pinned close snapshot already holds -- same
source (Source A; the endpoint constant lives in historical_backtest.py,
company names stay out of the prose), same pair, same interval, same
collection rule as data/PROVENANCE.json: paginated public market-data
klines, complete bars only, deduplicated by open time, no filling, no
interpolation.

It refuses to write anything unless the fetched bars are the pinned
series with more fields: identical open-time set (so the single declared
missing bar stays missing), and every close numerically identical to the
pinned close, compared as Decimal, bar by bar. A source that has revised
history, dropped a bar, or filled the gap is a different series than the
one the replay measured; that is reported, never overwritten. Prices are
stored as the exact strings the source returned.

This is the only file here that touches the network, it is not run by
the backtest or the tests, and re-running it against a changed source
fails the close check instead of silently replacing evidence. Public
historical market data only: no account, no key, no trading.

Usage:  python3 prototype/backtest/collect_ohlc.py
"""
import hashlib
import json
import sys
import time
import urllib.request
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import historical_backtest as hb  # noqa: E402

OUT_CSV = "btcusdt_spot_4h_ohlc.csv"
OUT_MANIFEST = "PROVENANCE_OHLC.json"
COLUMNS = ["open_time_ms", "open_usdt", "high_usdt", "low_usdt",
           "close_usdt"]


def fetch_bars(first_ms, last_ms, step_ms, fetch_instant_ms):
    """Paginate the public klines endpoint over [first_ms, last_ms].

    Complete bars only (bar close time before the fetch instant), bars
    outside the pinned range discarded, deduplicated by open time.
    Returns {open_ms: (open, high, low, close)} with the price strings
    exactly as returned.
    """
    bars = {}
    cursor = first_ms
    while cursor <= last_ms:
        url = (f"{hb.SOURCE_A_KLINES_ENDPOINT}&startTime={cursor}"
               f"&endTime={last_ms + step_ms - 1}&limit=1000")
        with urllib.request.urlopen(url, timeout=30) as resp:
            try:
                page = json.loads(resp.read().decode())
            except (ValueError, RecursionError) as exc:
                # RecursionError included, measured 2026-12-31: a
                # source page nested 16,000 deep escaped as a raw
                # RecursionError instead of a named refusal.
                raise ValueError(
                    f"source page is not bounded JSON: {exc}") from exc
        if not page:
            break
        for k in page:
            open_ms, close_ms = int(k[0]), int(k[6])
            if first_ms <= open_ms <= last_ms and close_ms < fetch_instant_ms:
                bars[open_ms] = (k[1], k[2], k[3], k[4])
        nxt = max(int(k[0]) for k in page) + step_ms
        if nxt <= cursor:
            raise ValueError("pagination did not advance")
        cursor = nxt
        time.sleep(0.2)  # a handful of pages; stay far from any limit
    return bars


def main():
    man, rows = hb.load_series()  # the pinned series, provenance-enforced
    fetch_instant = datetime.now(timezone.utc)
    bars = fetch_bars(man["first_open_ms"], man["last_open_ms"],
                      man["step_ms"],
                      int(fetch_instant.timestamp() * 1000))
    pinned = dict(rows)
    if set(bars) != set(pinned):
        raise SystemExit(
            f"REFUSED: fetched open times differ from the pinned series "
            f"(extra {sorted(set(bars) - set(pinned))[:5]}, "
            f"missing {sorted(set(pinned) - set(bars))[:5]}); "
            f"nothing written")
    diverged = [t for t, close in rows
                if Decimal(bars[t][3]) != Decimal(str(close))]
    if diverged:
        raise SystemExit(
            f"REFUSED: {len(diverged)} fetched closes diverge from the "
            f"pinned series (first at {diverged[0]}: fetched "
            f"{bars[diverged[0]][3]} vs pinned {pinned[diverged[0]]}); "
            f"the source revised history or this is not the same series. "
            f"Nothing written, pinned snapshot untouched")
    lines = [",".join(COLUMNS)] + [
        f"{t},{bars[t][0]},{bars[t][1]},{bars[t][2]},{bars[t][3]}"
        for t, _ in rows]
    raw = ("\n".join(lines) + "\n").encode()
    (hb.DATA / OUT_CSV).write_bytes(raw)
    manifest = {
        "collected_utc": fetch_instant.strftime("%Y-%m-%d"),
        "fetch_instant_utc": fetch_instant.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "collection_rule": (
            "paginated public market-data klines, complete bars only "
            "(bar close time before the fetch instant), deduplicated by "
            "open time, no filling, no interpolation; range bounded to "
            "exactly the pinned close snapshot's first and last open "
            "times; write refused unless the open-time set is identical "
            "to the pinned series and every close is numerically "
            "identical to the pinned close (Decimal comparison, bar by "
            "bar); prices stored as the exact strings the source "
            "returned"),
        "columns": COLUMNS,
        "closes_verified_against": {
            "file": man["file"], "sha256": man["sha256"],
            "bars_compared": len(rows), "divergences": 0},
        "collect_code": "../collect_ohlc.py",
        "declared_missing_open_ms": man["declared_missing_open_ms"],
        "endpoint_constant": "SOURCE_A_KLINES_ENDPOINT in "
                             "../historical_backtest.py",
        "field": "open,high,low,close",
        "file": OUT_CSV,
        "first_open_ms": man["first_open_ms"],
        "interval": man["interval"],
        "last_open_ms": man["last_open_ms"],
        "market": man["market"],
        "notes": (
            "One venue, USDT-quoted, 4h OHLC: the intra-bar twin of the "
            "pinned close snapshot, not the four-source median, not a "
            "TWAP, not BTC/USD. A 4h low is one venue's worst trade in "
            "the bar; it carries no duration, no size, and no promise "
            "the other three sources printed it. The single missing bar "
            "(2020-02-19 12:00 UTC open) was absent from the source "
            "response again; it is declared here, never filled."),
        "pair": man["pair"],
        "rows": len(rows),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "source_label": man["source_label"],
        "step_ms": man["step_ms"],
    }
    (hb.DATA / OUT_MANIFEST).write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"wrote {OUT_CSV}: {len(rows)} bars, closes identical to the "
          f"pinned series on every bar, sha256 {manifest['sha256']}")


if __name__ == "__main__":
    main()

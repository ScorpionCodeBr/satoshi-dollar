#!/usr/bin/env python3
"""Collect the two pieces of liquidity evidence closes cannot give.

The locked minute snapshots are close-only, so every earlier record
named the same residue: liquidity with a book, and a fourth source.
This collects, once, from public endpoints with no account and no
key, and refuses to overwrite a committed snapshot unless --force:

* One order-book snapshot of the design's four venues (sources A-D
  in prose; the endpoint constants below are code, because code has
  to call something real). A book is an instant, not a crash: what
  it can measure is the executable cost of a stated size at the
  collection instant, and whether the book-walking mechanism is
  right on real books. It cannot say what March 2020 cost. Requests
  are sequential, so the four books are seconds apart, never
  simultaneous; each fetch instant is recorded. Two endpoints cap
  the levels returned, so the request cap is recorded too -- a walk
  that exhausts a capped book is inconclusive past the cap, not
  evidence the market was empty.

* A fourth PRESENT source for March 2020, labelled E, which is not
  source C. Source C's public candle endpoint still serves only its
  most recent candles (probed in the March 2020 manifest), so the
  historical fourth chair cannot be filled by C from that endpoint.
  E was chosen for one declared reason, recorded before any number
  was computed from it: its public candle endpoint serves
  one-minute BTC/USD history for March 2020 with traded volume,
  which the three locked sources' snapshots do not carry. That is
  an availability choice, not an adoption: the spec's source set is
  unchanged, E is a candidate whose measured effect the council can
  read, and choosing a venue after the crash because its archive
  survived is itself a selection effect the record must keep.
  Volume rides along because it is the only real March 2020
  liquidity observable this collection can get -- how much actually
  traded in a minute, never what a stated size would have cost.

Prices, quantities and volumes are stored as the exact strings (or
exact JSON number text) the sources returned. Missing minutes stay
empty and are declared by exact open time. A 429 is a hard stop,
never retried (``collect_twap_2020_03._get_json``). Network file,
not run by the backtest or the tests.

Usage:  python3 prototype/backtest/collect_liquidity_evidence.py [--force]
"""
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import collect_twap_2020_03 as base  # noqa: E402

DATA = HERE / "data"
BOOKS_FILE = "order_books_snapshot.json"
BOOKS_MANIFEST = "PROVENANCE_ORDER_BOOKS.json"
E_FILE = "btc_1m_source_e_2020_03.csv"
E_MANIFEST = "PROVENANCE_SOURCE_E_2020_03.json"
E_COLUMNS = ["open_time_s", "source_e_close_usd",
             "source_e_volume_btc"]

# Exact public endpoints. A-D are the venues of
# collect_twap_2020_03.py, here at their book endpoints; E is the
# historical-candle candidate the docstring declares.
SOURCE_A_BOOK_ENDPOINT = ("https://data-api.binance.vision/api/v3/"
                          "depth?symbol=BTCUSDT&limit=1000")
SOURCE_B_BOOK_ENDPOINT = ("https://api.exchange.coinbase.com/"
                          "products/BTC-USD/book?level=2")
SOURCE_C_BOOK_ENDPOINT = ("https://api.kraken.com/0/public/Depth"
                          "?pair=XBTUSD&count=500")
SOURCE_D_BOOK_ENDPOINT = ("https://www.bitstamp.net/api/v2/"
                          "order_book/btcusd/")
SOURCE_E_CANDLES_ENDPOINT = ("https://api-pub.bitfinex.com/v2/candles/"
                             "trade:1m:tBTCUSD/hist")
# Levels the REQUEST caps each side at; None where the request asks
# for the aggregated book whole (the venue may still cap it, which
# this collection cannot see and therefore does not claim away).
BOOK_REQUEST_CAPS = {"A": 1000, "B": None, "C": 500, "D": None}
BOOK_QUOTES = {"A": "USDT", "B": "USD", "C": "USD", "D": "USD"}


def _now():
    return datetime.now(timezone.utc)


def _stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _levels(rows):
    """[[price, quantity], ...] as exact text, extra fields dropped.

    Aggregated books carry a third field on two venues (order count,
    level timestamp); it is not stored, because no number here reads
    it and storing it would imply one might.
    """
    out = []
    for row in rows:
        if not isinstance(row, list) or len(row) < 2:
            raise ValueError(f"malformed book level {row!r}")
        out.append([str(row[0]), str(row[1])])
    return out


def fetch_books():
    books = {}
    fetched = _now()
    a = base._get_json(SOURCE_A_BOOK_ENDPOINT)
    books["A"] = {"fetched_utc": _stamp(fetched),
                  "bids": _levels(a["bids"]),
                  "asks": _levels(a["asks"])}
    fetched = _now()
    b = base._get_json(SOURCE_B_BOOK_ENDPOINT)
    books["B"] = {"fetched_utc": _stamp(fetched),
                  "bids": _levels(b["bids"]),
                  "asks": _levels(b["asks"])}
    fetched = _now()
    c = base._get_json(SOURCE_C_BOOK_ENDPOINT)
    if c.get("error"):
        raise ValueError(f"source C book errors: {c['error']}")
    (pair, book), = c["result"].items()
    books["C"] = {"fetched_utc": _stamp(fetched), "pair": pair,
                  "bids": _levels(book["bids"]),
                  "asks": _levels(book["asks"])}
    fetched = _now()
    d = base._get_json(SOURCE_D_BOOK_ENDPOINT)
    books["D"] = {"fetched_utc": _stamp(fetched),
                  "venue_timestamp_s": str(d["timestamp"]),
                  "bids": _levels(d["bids"]),
                  "asks": _levels(d["asks"])}
    for label, book in books.items():
        book["quote"] = BOOK_QUOTES[label]
        book["request_cap_levels"] = BOOK_REQUEST_CAPS[label]
        if not book["bids"] or not book["asks"]:
            raise ValueError(f"source {label} returned an empty side")
    return books


def fetch_source_e(first, last):
    """One-minute closes and volumes, chunked inside the page limit.

    Candle rows are [open_ms, open, close, high, low, volume]; the
    ordering is checked, not trusted -- a row whose open or close
    sits outside [low, high] refuses the whole collection, because
    that is what a misread column order would look like.
    """
    bars, requests, cursor = {}, 0, first
    while cursor <= last:
        end = min(cursor + 7_999 * 60, last)
        page = base._get_json(
            f"{SOURCE_E_CANDLES_ENDPOINT}?start={cursor * 1000}"
            f"&end={end * 1000}&limit=10000&sort=1")
        requests += 1
        if len(page) >= 10_000:
            raise ValueError("source E page hit its limit; the chunk "
                             "size no longer proves completeness")
        for row in page:
            if not isinstance(row, list) or len(row) != 6:
                raise ValueError(f"malformed source E candle {row!r}")
            open_s = int(row[0]) // 1000
            if int(row[0]) % 1000 or open_s % 60:
                raise ValueError(f"source E candle off the minute "
                                 f"grid: {row[0]!r}")
            o, close, high, low, volume = (float(x) for x in row[1:])
            if not (low <= o <= high and low <= close <= high
                    and low > 0 and volume >= 0):
                raise ValueError(f"source E candle inconsistent "
                                 f"(column order?): {row!r}")
            if not first <= open_s <= last:
                continue
            kept = (str(row[2]), str(row[5]))
            if open_s in bars and bars[open_s] != kept:
                raise ValueError(f"conflicting source E minutes at "
                                 f"{open_s}")
            bars[open_s] = kept
        cursor = end + 60
        time.sleep(1.0)
    return bars, requests


def main():
    force = "--force" in sys.argv[1:]
    for name in (BOOKS_FILE, E_FILE):
        if (DATA / name).exists() and not force:
            raise SystemExit(f"{name} already exists; a committed "
                             f"snapshot is not silently replaced "
                             f"(--force to re-collect)")
    first, last = base.FIRST_OPEN_S, base.LAST_OPEN_S

    books = fetch_books()
    raw = (json.dumps(books, indent=1, sort_keys=True) + "\n").encode()
    (DATA / BOOKS_FILE).write_bytes(raw)
    manifest = {
        "collect_code": "../collect_liquidity_evidence.py",
        "collected_utc": books["A"]["fetched_utc"][:10],
        "collection_rule": (
            "one public aggregated order-book snapshot per design "
            "venue (sources A-D), fetched sequentially in label "
            "order, each fetch instant recorded in the snapshot; "
            "price and quantity stored as the exact text returned; "
            "order-count and level-timestamp fields dropped; "
            "request level caps recorded per venue, so a walk that "
            "exhausts a capped side is inconclusive past the cap"),
        "endpoint_constants": {
            name: f"SOURCE_{name}_BOOK_ENDPOINT in "
                  f"../collect_liquidity_evidence.py" for name in "ABCD"},
        "file": BOOKS_FILE,
        "levels": {label: {"bids": len(b["bids"]),
                           "asks": len(b["asks"])}
                   for label, b in sorted(books.items())},
        "notes": (
            "an instant at collection time, never a crash book and "
            "never simultaneous across venues; source A quotes USDT, "
            "the rest USD; no fees, no account, no trading"),
        "quotes": BOOK_QUOTES,
        "request_cap_levels": BOOK_REQUEST_CAPS,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "source_labels": sorted(books),
    }
    (DATA / BOOKS_MANIFEST).write_text(
        json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    print("books:", manifest["levels"],
          {k: v["fetched_utc"] for k, v in sorted(books.items())})

    fetch_instant = _now()
    bars, requests = fetch_source_e(first, last)
    grid = list(range(first, last + 60, 60))
    missing = [t for t in grid if t not in bars]
    lines = [",".join(E_COLUMNS)] + [
        f"{t},{bars[t][0]},{bars[t][1]}" if t in bars else f"{t},,"
        for t in grid]
    raw = ("\n".join(lines) + "\n").encode()
    (DATA / E_FILE).write_bytes(raw)
    manifest = {
        "april_start_s": base.APRIL_START_S,
        "collect_code": "../collect_liquidity_evidence.py",
        "collected_utc": fetch_instant.strftime("%Y-%m-%d"),
        "collection_rule": (
            "public one-minute BTC/USD candle closes and traded "
            "volumes for exactly the locked March 2020 grid "
            "(preceding hour and boundary bar included), chunked "
            "inside the page limit with a page at the limit refused, "
            "candle column order checked per row, conflicting "
            "minutes refused, no filling, no interpolation; exact "
            "JSON number text stored; a missing minute is empty "
            "fields declared by exact open time below"),
        "columns": E_COLUMNS,
        "declared_missing_open_s": {"E": missing},
        "endpoint_constants": {
            "E": "SOURCE_E_CANDLES_ENDPOINT in "
                 "../collect_liquidity_evidence.py"},
        "fetch_instant_utc": _stamp(fetch_instant),
        "fields": ["close", "volume_btc"],
        "file": E_FILE,
        "first_open_s": first,
        "interval": "1m",
        "last_open_s": last,
        "march_start_s": base.MARCH_START_S,
        "notes": (
            "source E is NOT source C and is not adopted: chosen "
            "before any number was computed from it for the one "
            "declared reason that its public endpoint serves "
            "March 2020 one-minute history with volume; an archive "
            "that survived is a selection effect, recorded as one"),
        "requests": requests,
        "rows": len(grid),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "source_labels": ["E"],
        "step_s": 60,
    }
    (DATA / E_MANIFEST).write_text(
        json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    print(f"source E: {len(bars)} minutes of {len(grid)}, "
          f"{len(missing)} missing, {requests} requests")


if __name__ == "__main__":
    main()

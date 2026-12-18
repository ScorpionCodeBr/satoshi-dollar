#!/usr/bin/env python3
"""Collect one-minute closes for the crash months after March 2020.

The March 2020 collector (collect_twap_2020_03.py) is pinned to its
month and its committed snapshot; this is the same collection rule
for the later crash months the record owed, with the month as a
parameter and nothing else changed: the same public endpoints
(imported from that module, sources A-D in prose), the same
preceding hour and boundary bar, exact close text as returned,
missing minutes empty and declared by exact open time, no filling,
no interpolation, source C probed for the requested month instead
of assumed absent, and a refusal to overwrite a committed snapshot
unless --force is passed. If source C ever serves a requested
month, this refuses to write a three-source snapshot for it.

Which months, declared before collecting: May 2021 and November
2022 were the named queue, and the pinned 4h series ranks June 2022
worse than both (worst close inside a 7-day window, by entry month:
2020-03 0.5256x, 2022-06 0.6318x, 2021-05 0.6727x, 2022-05
0.7122x, 2022-11 0.7425x; crash_months_backtest.py recomputes the
ranking from the pinned series, including the 2026 entries this
round does not measure and why). May 2022 is collected too, ranked
above November. Measuring only the two named months would have
skipped the worst complete month after March 2020.

Public historical market data only: no account, no key, no trading.
Network file, not run by the backtest or the tests.

Usage:  python3 prototype/backtest/collect_twap_crashes.py 2021-05 [...]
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
STEP_S = 60


def month_bounds(label):
    start = datetime.strptime(label, "%Y-%m").replace(
        tzinfo=timezone.utc)
    end = start.replace(year=start.year + start.month // 12,
                        month=start.month % 12 + 1)
    return int(start.timestamp()), int(end.timestamp())


def _keep(bars, open_s, close_text, first, last):
    if not first <= open_s <= last or open_s % STEP_S:
        return
    if open_s in bars and bars[open_s] != close_text:
        raise ValueError(f"conflicting closes for minute {open_s}: "
                         f"{bars[open_s]!r} vs {close_text!r}")
    bars[open_s] = close_text


def fetch_source_a(first, last):
    bars, cursor, requests = {}, first, 0
    while cursor <= last:
        page = base._get_json(
            f"{base.SOURCE_A_ENDPOINT}&startTime={cursor * 1000}"
            f"&endTime={(last + STEP_S) * 1000 - 1}&limit=1000")
        requests += 1
        if not page:
            break
        for k in page:
            _keep(bars, int(k[0]) // 1000, str(k[4]), first, last)
        nxt = max(int(k[0]) for k in page) // 1000 + STEP_S
        if nxt <= cursor:
            raise ValueError("source A pagination did not advance")
        cursor = nxt
        time.sleep(0.15)
    return bars, requests


def fetch_source_b(first, last):
    bars, cursor, requests = {}, first, 0
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    while cursor <= last:
        end = min(cursor + 299 * STEP_S, last)
        start_text = datetime.fromtimestamp(cursor, timezone.utc).strftime(fmt)
        end_text = datetime.fromtimestamp(end, timezone.utc).strftime(fmt)
        page = base._get_json(f"{base.SOURCE_B_ENDPOINT}&start={start_text}"
                              f"&end={end_text}")
        requests += 1
        for row in page:
            _keep(bars, int(row[0]), str(row[4]), first, last)
        cursor = end + STEP_S
        time.sleep(0.15)
    return bars, requests


def fetch_source_d(first, last):
    bars, cursor, requests = {}, first, 0
    while cursor <= last:
        page = base._get_json(f"{base.SOURCE_D_ENDPOINT}&limit=1000"
                              f"&start={cursor}")
        requests += 1
        rows = page["data"]["ohlc"]
        if page["data"].get("pair") not in (None, "BTC/USD"):
            raise ValueError(f"source D answered for "
                             f"{page['data'].get('pair')!r}, not BTC/USD")
        if not rows:
            break
        for row in rows:
            _keep(bars, int(row["timestamp"]), str(row["close"]),
                  first, last)
        nxt = max(int(r["timestamp"]) for r in rows) + STEP_S
        if nxt <= cursor:
            raise ValueError("source D pagination did not advance")
        cursor = nxt
        time.sleep(0.15)
    return bars, requests


def probe_source_c(month_start, month_end):
    probes = []
    for interval in (1, 60):
        data = base._get_json(f"{base.SOURCE_C_ENDPOINT}"
                              f"&interval={interval}&since={month_start}")
        rows = data["result"]["XXBTZUSD"]
        stamps = [int(r[0]) for r in rows]
        probes.append({
            "interval_minutes": interval,
            "requested_since_s": month_start,
            "rows_returned": len(rows),
            "first_open_s": min(stamps) if stamps else None,
            "last_open_s": max(stamps) if stamps else None,
            "rows_in_month": sum(month_start <= t < month_end
                                 for t in stamps),
            "errors": data.get("error", []),
        })
        time.sleep(0.3)
    return probes


def collect(label, force=False):
    month_start, month_end = month_bounds(label)
    tag = label.replace("-", "_")
    out_csv = f"btc_1m_closes_{tag}.csv"
    out_manifest = f"PROVENANCE_TWAP_{tag}.json"
    if (DATA / out_csv).exists() and not force:
        raise SystemExit(f"{out_csv} already exists; a committed "
                         f"snapshot is not silently replaced "
                         f"(--force to re-collect)")
    first, last = month_start - 3660, month_end - 60
    fetch_instant = datetime.now(timezone.utc)
    probes = probe_source_c(month_start, month_end)
    if any(p["rows_in_month"] for p in probes):
        raise SystemExit(f"source C now returns {label} candles; "
                         f"extend this collector to four sources "
                         f"instead of writing a three-source snapshot")
    series, requests = {}, {}
    for name, fetch in (("A", fetch_source_a), ("B", fetch_source_b),
                        ("D", fetch_source_d)):
        series[name], requests[name] = fetch(first, last)
        print(f"{label} source {name}: {len(series[name])} minutes, "
              f"{requests[name]} requests", flush=True)
    grid = list(range(first, last + STEP_S, STEP_S))
    missing = {name: [t for t in grid if t not in series[name]]
               for name in series}
    lines = [",".join(base.COLUMNS)] + [
        f"{t},{series['A'].get(t, '')},{series['B'].get(t, '')},"
        f"{series['D'].get(t, '')}" for t in grid]
    raw = ("\n".join(lines) + "\n").encode()
    (DATA / out_csv).write_bytes(raw)
    manifest = {
        "collect_code": "../collect_twap_crashes.py",
        "collected_utc": fetch_instant.strftime("%Y-%m-%d"),
        "collection_rule": (
            f"public one-minute candle closes for {label} UTC plus "
            f"the preceding hour and its boundary bar, paginated "
            f"within each endpoint's page limit, deduplicated by "
            f"open time with conflicting closes refused, no filling, "
            f"no interpolation; closes stored as the exact strings "
            f"or exact JSON number text the sources returned; a "
            f"missing minute is an empty field declared by exact "
            f"open time below, never a repaired price; the March "
            f"2020 collection rule with the month as a parameter"),
        "columns": base.COLUMNS,
        "declared_missing_open_s": missing,
        "endpoint_constants": {
            name: f"SOURCE_{name}_ENDPOINT in ../collect_twap_2020_03.py"
            for name in "ABCD"},
        "fetch_instant_utc": fetch_instant.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "field": "close",
        "file": out_csv,
        "first_open_s": first,
        "interval": "1m",
        "last_open_s": last,
        "month": label,
        "month_start_s": month_start,
        "month_end_s": month_end,
        "notes": (
            "Three of the design's four sources: A is USDT-quoted, "
            "B and D are USD-quoted, exactly as the oracle prototype "
            "configures them. Source C's public candle endpoint "
            "answered a request for this month with only its most "
            "recent candles (source_c_probe), so this snapshot is "
            "not a four-source price and must never be quoted as "
            "one; three present sources meet the spec minimum, but "
            "one source more than 1% from the median then leaves "
            "fewer than three agreeing and the minute fails closed. "
            "A candle close is the last trade of its minute, not a "
            "spot sample taken at the boundary. Redistribution terms "
            "for these public endpoints have not been reviewed here."),
        "pairs": {"A": "BTCUSDT", "B": "BTC-USD", "C": "XBTUSD",
                  "D": "BTC/USD"},
        "requests": requests,
        "rows": len(grid),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "source_c_probe": probes,
        "source_labels": ["A", "B", "D"],
        "step_s": STEP_S,
    }
    (DATA / out_manifest).write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"wrote {out_csv}: {len(grid)} grid minutes, missing "
          f"{ {k: len(v) for k, v in missing.items()} }, "
          f"sha256 {manifest['sha256']}", flush=True)


if __name__ == "__main__":
    labels = [a for a in sys.argv[1:] if a != "--force"]
    if not labels:
        raise SystemExit(__doc__)
    for month_label in labels:
        collect(month_label, force="--force" in sys.argv[1:])

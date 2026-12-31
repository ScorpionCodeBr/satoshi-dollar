#!/usr/bin/env python3
"""Liquidity with a book, and a fourth present source, measured.

Every earlier record stopped at the same wall: the locked snapshots
are close-only, so spread, depth and market impact were sized as
dispersion and headroom, never measured, and March 2020 attested on
three venues because source C's public endpoint serves no history.
``collect_liquidity_evidence.py`` collected what is actually
obtainable, and this module measures exactly that, no more:

* The book, at its instant. One aggregated order-book snapshot per
  design venue (A-D, sequential seconds, quotes and request caps in
  the manifest), walked in exact ``Decimal`` arithmetic for stated
  sizes: volume-weighted price, cost against the mid in basis
  points, levels consumed, depth within stated bands. Sizes are
  declared hypotheses anchored to the design, not a flow
  distribution: one mint leg at par ($10,000), a whole vault at
  entry ($20,000), then correlated exits of 10, 100 and 1,000 mints
  ($100,000 to $10,000,000). The quantity walked is the notional
  divided by that book's own mid, both directions, so buy and sell
  are the same coins. A side that runs out returns no price -- and
  where the request capped the levels, exhaustion is inconclusive
  past the cap, never reported as an empty market. Venues are never
  consolidated: the books are seconds apart, one quotes USDT, and
  moving coins or cash between venues mid-exit is an operation with
  its own delay, so a merged book would be an upper bound wearing
  an executable price. Fees are excluded and said so; a book is
  displayed liquidity at one calm instant, which says nothing by
  itself about a crash minute, and this module never divides one
  into the other.

* The fourth chair, filled by a candidate. Source E (not C, not
  adopted; the collector records why it was chosen before any
  number existed) joins the locked March 2020 grid, and the SAME
  imported machinery -- the oracle's median and discard rule through
  ``twap_backtest.minute_samples``, the same density gate, stress
  window and clock hours through ``twap_backtest.attestations`` --
  runs with three sources and with four. What is reported is the
  difference in both directions: minutes and hours rescued, minutes
  and hours LOST (a fourth print moves the median, so it can contest
  a minute three venues agreed on; hiding that half would be
  advertising), and how far the attested price moved on the hours
  both sets attested. One crash month, candle closes, a venue picked
  because its archive survived: a measurement of what a fourth
  present source would have done there, never a probability and
  never a change to the spec's source set.

* Real traded volume, the one March 2020 liquidity observable. E's
  one-minute volume says how much actually traded in a minute --
  whole month, and in the hours the three-source price refused --
  and how large a stated exit is against that minute. Volume is not
  depth: a minute that traded $1,000,000 through a falling book does
  not promise the next $100,000 at its close, so no slippage is
  derived from it here.

Hostile input is bounded, not hoped away: manifest size (the same
declared ceiling as the other provenance loaders) and snapshot size
and level count are capped before parsing walks anything, level text must be
plain decimal (no NaN, no infinity, no underscores, no sign),
sides must be strictly ordered with no duplicate price, and a
crossed or locked book is refused by name instead of walked.

Usage:  python3 prototype/backtest/liquidity_book_backtest.py
No network, no real funds, no trading: it reads committed snapshots.
"""
import csv
import hashlib
import io
import json
import math
import re
import sys
import time
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import historical_backtest as hb  # noqa: E402
import stress_boundaries_backtest as sb  # noqa: E402
import twap_backtest as tb  # noqa: E402

DATA = HERE / "data"
BOOKS_MANIFEST = "PROVENANCE_ORDER_BOOKS.json"
E_MANIFEST = "PROVENANCE_SOURCE_E_2020_03.json"
MINT = 10_000  # simulate.MINT, pinned by test against the engine
# Declared sizes (docstring): one mint leg, a whole vault, then
# correlated exits. Notionals at each book's own mid.
NOTIONALS = (MINT, 2 * MINT, 10 * MINT, 100 * MINT, 1_000 * MINT)
DEPTH_BANDS_BPS = (10, 50, 100, 200)
# Hostile-input ceilings, declared: the committed snapshot is about
# 2 MB with under 27,000 levels on its deepest side, so these leave
# real books room while a giant or pathological file is refused
# before any walk. No ceiling would not be "fast", it would be
# unbounded.
MAX_SNAPSHOT_BYTES = 16_000_000
MAX_LEVELS_PER_SIDE = 100_000
MAX_VENUES = 8
_PLAIN_DECIMAL = re.compile(r"[0-9]{1,20}(\.[0-9]{1,20})?\Z")


def _decimal(text, what):
    if not isinstance(text, str) or not _PLAIN_DECIMAL.match(text):
        raise ValueError(f"{what} {text!r} is not plain unsigned "
                         f"decimal text")
    value = Decimal(text)
    if value <= 0:
        raise ValueError(f"{what} {text!r} is not positive")
    return value


def validate_book(label, book):
    """One book, checked whole before anything walks it.

    Returns the book with Decimal levels. Strict order is required,
    not sorted into place: a side the venue did not order, or a
    duplicate price, is a malformed snapshot, and quietly repairing
    third-party data is how a measurement starts inventing it.
    """
    if not isinstance(book, dict) or set(book) < {"bids", "asks"}:
        raise ValueError(f"source {label} book lacks bids/asks")
    sides = {}
    for side, descending in (("bids", True), ("asks", False)):
        rows = book[side]
        if not isinstance(rows, list) or not rows:
            raise ValueError(f"source {label} {side} is empty")
        if len(rows) > MAX_LEVELS_PER_SIDE:
            raise ValueError(f"source {label} {side} has {len(rows)} "
                             f"levels, over the declared "
                             f"{MAX_LEVELS_PER_SIDE} ceiling")
        levels = []
        for row in rows:
            if not isinstance(row, list) or len(row) != 2:
                raise ValueError(f"source {label} {side} level "
                                 f"{row!r} is not [price, quantity]")
            levels.append((_decimal(row[0], f"{label} price"),
                           _decimal(row[1], f"{label} quantity")))
        for (p0, _), (p1, _) in zip(levels, levels[1:], strict=False):
            if not (p0 > p1 if descending else p0 < p1):
                raise ValueError(f"source {label} {side} not strictly "
                                 f"ordered at {p0} then {p1}")
        sides[side] = levels
    if sides["bids"][0][0] >= sides["asks"][0][0]:
        raise ValueError(f"source {label} book is crossed or locked: "
                         f"best bid {sides['bids'][0][0]}, best ask "
                         f"{sides['asks'][0][0]}")
    return {**book, **sides,
            "mid": (sides["bids"][0][0] + sides["asks"][0][0]) / 2}


def _gated_bytes(data_dir, manifest_name, required):
    path = Path(data_dir) / manifest_name
    if not path.exists():
        raise ValueError(f"no {manifest_name}: data without source, "
                         f"collection date and hash is not evidence")
    if path.stat().st_size > hb.MAX_MANIFEST_BYTES:
        raise ValueError(f"{manifest_name} is larger than "
                         f"{hb.MAX_MANIFEST_BYTES} bytes; refused by "
                         f"size before a byte is read")
    text = path.read_text()
    if len(text.encode()) > hb.MAX_MANIFEST_BYTES:
        raise ValueError(f"{manifest_name} is larger than "
                         f"{hb.MAX_MANIFEST_BYTES} bytes; refused by "
                         f"size")
    try:
        man = json.loads(text)
    except RecursionError:
        # RecursionError: a manifest nested 16,000 deep is inside
        # the ceiling and escaped as a raw crash, not this loader's
        # named ValueError refusal (measured 2026-12-31).
        raise ValueError(f"{manifest_name} JSON nesting too "
                         "deep") from None
    if required - set(man):
        raise ValueError(f"{manifest_name} lacks "
                         f"{sorted(required - set(man))}")
    datetime.strptime(man["collected_utc"], "%Y-%m-%d")
    target = Path(data_dir) / man["file"]
    if target.stat().st_size > MAX_SNAPSHOT_BYTES:
        # Before the read, not after: a ceiling checked on bytes
        # already in memory bounds nothing.
        raise ValueError(f"{man['file']} is {target.stat().st_size} "
                         f"bytes, over the declared "
                         f"{MAX_SNAPSHOT_BYTES} ceiling")
    raw = target.read_bytes()
    if len(raw) > MAX_SNAPSHOT_BYTES:
        raise ValueError(f"{man['file']} is larger than "
                         f"{MAX_SNAPSHOT_BYTES} bytes; refused by size")
    if hashlib.sha256(raw).hexdigest() != man["sha256"]:
        raise ValueError(f"{man['file']} hash disagrees with its "
                         f"manifest: not the recorded snapshot")
    return man, raw


def load_books(data_dir=DATA):
    man, raw = _gated_bytes(data_dir, BOOKS_MANIFEST,
                            {"file", "sha256", "collected_utc",
                             "source_labels", "levels", "quotes",
                             "request_cap_levels", "collection_rule"})
    try:
        books = json.loads(raw.decode())
    except RecursionError:
        # RecursionError: same shape as the manifest above; the
        # snapshot is hash-pinned, but a pinned hostile nesting is
        # still this loader's ValueError, not a crash.
        raise ValueError("book snapshot JSON nesting too "
                         "deep") from None
    if not isinstance(books, dict) or len(books) > MAX_VENUES:
        raise ValueError("book snapshot is not a bounded venue map")
    if sorted(books) != man["source_labels"]:
        raise ValueError("book venues disagree with the manifest")
    out = {}
    for label, book in sorted(books.items()):
        if {s: len(book[s]) for s in ("bids", "asks")} \
                != man["levels"][label] \
                or book.get("quote") != man["quotes"][label] \
                or book.get("request_cap_levels") \
                != man["request_cap_levels"][label]:
            raise ValueError(f"source {label} book disagrees with "
                             f"its manifest declaration")
        out[label] = validate_book(label, book)
    return man, out


def walk(levels, quantity):
    """Execute ``quantity`` BTC against one side, exactly.

    Returns None where the side cannot fill it -- no extrapolation,
    no last-price fiction. Linear in levels consumed, and the caller
    has already bounded the side.
    """
    if not isinstance(quantity, Decimal) or quantity <= 0:
        raise ValueError(f"quantity {quantity!r} is not a positive "
                         f"Decimal")
    remaining, paid, consumed = quantity, Decimal(0), 0
    for price, available in levels:
        take = min(remaining, available)
        paid += take * price
        remaining -= take
        consumed += 1
        if remaining == 0:
            return {"vwap": paid / quantity, "levels": consumed,
                    "worst_price": price, "total": paid}
    return None


def measure_book(book, notionals=NOTIONALS):
    """Spread, band depth and stated-size costs for one book."""
    mid = book["mid"]
    spread_bps = (book["asks"][0][0] - book["bids"][0][0]) / mid * 10_000
    depth = {}
    for band in DEPTH_BANDS_BPS:
        frac = Decimal(band) / 10_000
        cap = book.get("request_cap_levels")
        depth[band] = {
            "bids_usd": sum((p * q for p, q in book["bids"]
                             if p >= mid * (1 - frac)), Decimal(0)),
            "asks_usd": sum((p * q for p, q in book["asks"]
                             if p <= mid * (1 + frac)), Decimal(0)),
            # A capped side whose farthest returned level still
            # sits inside the band may hold more inside it unseen:
            # that depth is a lower bound, never a total. (The
            # committed source A book is exactly this case past
            # 50 bps; printing its 100 and 200 bps depth as equal
            # totals would have invented an empty ring.)
            "bids_lower_bound": bool(
                cap and len(book["bids"]) >= cap
                and book["bids"][-1][0] >= mid * (1 - frac)),
            "asks_lower_bound": bool(
                cap and len(book["asks"]) >= cap
                and book["asks"][-1][0] <= mid * (1 + frac)),
        }
    sizes = {}
    for notional in notionals:
        quantity = Decimal(notional) / mid
        row = {"btc": quantity}
        for direction, side in (("sell", "bids"), ("buy", "asks")):
            filled = walk(book[side], quantity)
            if filled is None:
                cap = book.get("request_cap_levels")
                row[direction] = {
                    "filled": False,
                    # A capped side that ran out proves nothing past
                    # the cap; an uncapped one ran out of displayed
                    # book. The two are never the same sentence.
                    "inconclusive_past_cap": bool(
                        cap and len(book[side]) >= cap),
                    "displayed_btc": sum((q for _, q in book[side]),
                                         Decimal(0))}
            else:
                cost = (1 - filled["vwap"] / mid if direction == "sell"
                        else filled["vwap"] / mid - 1)
                row[direction] = {"filled": True,
                                  "vwap": filled["vwap"],
                                  "cost_bps": cost * 10_000,
                                  "levels": filled["levels"],
                                  "worst_price": filled["worst_price"]}
        sizes[notional] = row
    return {"mid": mid, "best_bid": book["bids"][0][0],
            "best_ask": book["asks"][0][0], "spread_bps": spread_bps,
            "depth": depth, "sizes": sizes,
            "levels": {s: len(book[s]) for s in ("bids", "asks")}}


def load_source_e(data_dir=DATA):
    """E's March 2020 grid, gated like every locked snapshot."""
    man, raw = _gated_bytes(data_dir, E_MANIFEST,
                            {"file", "sha256", "collected_utc",
                             "columns", "declared_missing_open_s",
                             "first_open_s", "last_open_s", "rows",
                             "step_s", "collection_rule", "notes"})
    if "NOT source C" not in man["notes"]:
        raise ValueError("the manifest no longer says E is not C; "
                         "that qualifier is part of the evidence")
    reader = csv.DictReader(io.StringIO(raw.decode()))
    if reader.fieldnames != man["columns"]:
        raise ValueError("source E columns disagree with its manifest")
    bars = {}
    opens = []
    for row in reader:
        open_s = int(row["open_time_s"])
        opens.append(open_s)
        close, volume = row["source_e_close_usd"], \
            row["source_e_volume_btc"]
        if close == "" and volume == "":
            continue
        if close == "" or volume == "":
            raise ValueError(f"source E minute {open_s} has half a row")
        close, volume = float(close), float(volume)
        if not (math.isfinite(close) and close > 0
                and math.isfinite(volume) and volume >= 0):
            raise ValueError(f"source E minute {open_s} is not a "
                             f"positive close with a real volume")
        bars[open_s] = (close, volume)
    step = man["step_s"]
    if isinstance(step, bool) or not isinstance(step, int) or step <= 0 \
            or isinstance(man["first_open_s"], bool) \
            or not isinstance(man["first_open_s"], int) \
            or isinstance(man["last_open_s"], bool) \
            or not isinstance(man["last_open_s"], int):
        # Step/endpoint guard 2026-12-31: same class as the four
        # loaders closed in round 76 -- step 0 made range() raise a
        # raw ValueError of its own wording, and non-integer
        # endpoints a raw TypeError.
        raise ValueError(f"step_s {step!r} and grid endpoints "
                         f"{man['first_open_s']!r}/"
                         f"{man['last_open_s']!r} are not plain "
                         "integers with a positive step")
    # Grid-count guard 2026-12-31: the grid list was built from the
    # manifest's endpoints and step before its length was compared
    # to the rows, and the file's size does not bound that span --
    # a ~70-byte file with a 16M-slot span took 1.2 s just building
    # the list it then refused. Refuse by count first: when the
    # count differs the exact check below would refuse anyway
    # (different lengths cannot be equal lists), and when it
    # matches the grid is bounded by the row count.
    grid_count = (man["last_open_s"] - man["first_open_s"]) // step + 1
    if grid_count != len(opens):
        raise ValueError(
            f"grid of {grid_count} slots for {len(opens)} rows: "
            "source E rows are not the manifest grid, refused by "
            "count before the grid is built")
    grid = list(range(man["first_open_s"],
                      man["last_open_s"] + step, step))
    if opens != grid or len(opens) != man["rows"]:
        raise ValueError("source E rows are not the manifest grid")
    if [t for t in grid if t not in bars] \
            != man["declared_missing_open_s"]["E"]:
        raise ValueError("source E missing minutes disagree with "
                         "the manifest declaration")
    return man, bars


def fourth_source_effect(rows, bars, march_start, april_start):
    """Three sources against four, same imported machinery, both ways."""
    if [t for t, _ in rows] != sorted(t for t, _ in rows):
        raise ValueError("locked rows are not in grid order")
    merged = [(t, {**present, **({"E": bars[t][0]} if t in bars
                                 else {})}) for t, present in rows]
    out = {}
    for name, series in (("three", rows), ("four", merged)):
        samples, evidence = tb.minute_samples(series)
        hours = [h for h in tb.attestations(samples, march_start,
                                            april_start) if h["march"]]
        out[name] = {"samples": samples, "evidence": evidence,
                     "hours": hours}
    three_s = {t for t, _ in out["three"]["samples"]}
    four_s = {t for t, _ in out["four"]["samples"]}
    three_h = {h["end_s"]: h for h in out["three"]["hours"]
               if h["attested"]}
    four_h = {h["end_s"]: h for h in out["four"]["hours"]
              if h["attested"]}
    moved = [abs(four_h[t]["price_cents"] / three_h[t]["price_cents"]
                 - 1) * 10_000 for t in sorted(three_h.keys()
                                               & four_h.keys())]
    refused_three = [h for h in out["three"]["hours"]
                     if not h["attested"]]
    return {
        "grid_minutes": len(rows),
        "three_samples": len(three_s), "four_samples": len(four_s),
        "minutes_rescued": sorted(four_s - three_s),
        "minutes_lost": sorted(three_s - four_s),
        "clock_hours": len(out["three"]["hours"]),
        "three_attested": len(three_h), "four_attested": len(four_h),
        "hours_rescued": sorted(four_h.keys() - three_h.keys()),
        "hours_lost": sorted(three_h.keys() - four_h.keys()),
        "common_hours": len(moved),
        "price_moved_bps_median": sb.nearest_rank(moved, 0.50),
        "price_moved_bps_p95": sb.nearest_rank(moved, 0.95),
        "price_moved_bps_max": max(moved) if moved else None,
        "refused_three_end_s": [h["end_s"] for h in refused_three],
        "three_evidence": out["three"]["evidence"],
        "four_evidence": out["four"]["evidence"],
    }


def volume_measurement(bars, refused_end_s, march_start, april_start):
    """What actually traded on E, per minute; never a slippage.

    Dollar figures are close times BTC volume -- close-marked, the
    snapshot holds no traded average -- not dollars that traded.
    """
    minutes = {t: close * volume for t, (close, volume) in bars.items()
               if march_start <= t < april_start}
    refused = {t: usd for t, usd in minutes.items()
               if any(end - 3600 <= t < end for end in refused_end_s)}
    def summary(values):
        usd = list(values.values())
        return {"minutes": len(usd),
                "median_usd": sb.nearest_rank(usd, 0.50),
                "p05_usd": sb.nearest_rank(usd, 0.05),
                "p95_usd": sb.nearest_rank(usd, 0.95),
                "max_usd": max(usd) if usd else None,
                "zero_minutes": sum(1 for x in usd if x == 0)}
    return {
        "month": summary(minutes),
        "refused_hours": summary(refused),
        # A stated exit against the minute it would have landed in:
        # in how many traded minutes was it over a tenth of
        # everything that traded there? A scale, not a cost.
        "over_tenth_of_minute": {
            notional: sum(1 for usd in minutes.values()
                          if notional > usd / 10)
            for notional in NOTIONALS},
        "traded_minutes": len(minutes),
    }


def run_all(data_dir=DATA):
    started = time.monotonic()
    books_man, books = load_books(data_dir)
    measured = {label: measure_book(book)
                for label, book in books.items()}
    book_seconds = time.monotonic() - started
    man, rows = tb.load_minutes(data_dir)
    e_man, bars = load_source_e(data_dir)
    if (e_man["first_open_s"], e_man["last_open_s"]) \
            != (man["first_open_s"], man["last_open_s"]):
        raise ValueError("source E grid is not the locked March grid")
    effect = fourth_source_effect(rows, bars, man["march_start_s"],
                                  man["april_start_s"])
    volume = volume_measurement(bars, effect["refused_three_end_s"],
                                man["march_start_s"],
                                man["april_start_s"])
    return {"books_manifest": books_man, "books": books,
            "measured": measured, "e_manifest": e_man,
            "e_minutes": len(bars), "effect": effect,
            "volume": volume, "book_seconds": book_seconds,
            "total_seconds": time.monotonic() - started}


def _utc(instant):
    return datetime.fromtimestamp(instant, timezone.utc).strftime(
        "%Y-%m-%d %H:%M")


def main():
    r = run_all()
    print("Order books at their collection instant (sequential "
          "seconds, fees excluded, venues never consolidated):")
    for label, m in r["measured"].items():
        book = r["books"][label]
        print(f"\n  {label} ({book['quote']}, {book['fetched_utc']}, "
              f"levels {m['levels']}, request cap "
              f"{book['request_cap_levels']}): mid {m['mid']:.2f}, "
              f"spread {m['spread_bps']:.3f} bps")
        for band, d in m["depth"].items():
            print(f"    depth within {band} bps: bids "
                  + (">=" if d["bids_lower_bound"] else "")
                  + f"${d['bids_usd']:,.0f}, asks "
                  + (">=" if d["asks_lower_bound"] else "")
                  + f"${d['asks_usd']:,.0f}"
                  + (" (lower bound: request cap inside the band)"
                     if d["bids_lower_bound"] or d["asks_lower_bound"]
                     else ""))
        for notional, row in m["sizes"].items():
            parts = []
            for direction in ("sell", "buy"):
                x = row[direction]
                parts.append(
                    f"{direction} {x['cost_bps']:.2f} bps "
                    f"({x['levels']} levels)" if x["filled"] else
                    f"{direction} UNFILLED"
                    + (" (inconclusive past request cap)"
                       if x["inconclusive_past_cap"]
                       else " (displayed book exhausted)")
                    + f", displayed {x['displayed_btc']:.3f} BTC")
            print(f"    ${notional:,} ({row['btc']:.4f} BTC at mid): "
                  + "; ".join(parts))
    e = r["effect"]
    print(f"\nFourth present source (E, not C, not adopted), March "
          f"2020, same oracle and gates: {e['grid_minutes']} grid "
          f"minutes, samples {e['three_samples']} three-source "
          f"against {e['four_samples']} four-source "
          f"(rescued {len(e['minutes_rescued'])}, lost "
          f"{len(e['minutes_lost'])}); {e['clock_hours']} clock "
          f"hours, attested {e['three_attested']} against "
          f"{e['four_attested']} (rescued "
          f"{[_utc(t) for t in e['hours_rescued']]}, lost "
          f"{[_utc(t) for t in e['hours_lost']]}); on "
          f"{e['common_hours']} common hours the attested price "
          f"moved median {e['price_moved_bps_median']:.2f} bps, p95 "
          f"{e['price_moved_bps_p95']:.2f}, max "
          f"{e['price_moved_bps_max']:.2f}.")
    for name in ("three_evidence", "four_evidence"):
        x = e[name]
        print(f"  {name}: insufficient {len(x['insufficient_close_s'])}"
              f" minutes, contested {len(x['contested_close_s'])}.")
    print(f"  Still refused with four: "
          f"{e['clock_hours'] - e['four_attested']} hours.")
    v = r["volume"]
    for name in ("month", "refused_hours"):
        s = v[name]
        print(f"Source E traded volume, {name}: {s['minutes']} "
              f"minutes, median ${s['median_usd']:,.0f} a minute, p05 "
              f"${s['p05_usd']:,.0f}, p95 ${s['p95_usd']:,.0f}, max "
              f"${s['max_usd']:,.0f}, zero-volume {s['zero_minutes']}.")
    print("Minutes (of "
          f"{v['traded_minutes']} traded) where a stated exit is over "
          "a tenth of everything that traded that minute: "
          + ", ".join(f"${n:,}: {c}" for n, c
                      in v["over_tenth_of_minute"].items()) + ".")
    print(f"\nTiming (this machine, under whatever load it carried): "
          f"books loaded and measured {r['book_seconds']:.3f}s, "
          f"whole run {r['total_seconds']:.3f}s.")
    print("\nLimits, attached to every number: one book instant in "
          "calm conditions at collection time, seconds apart across "
          "venues, displayed liquidity only, fees excluded, two "
          "sides capped by the request, no consolidation, and "
          "nothing here is a crash-minute cost; E is one candidate "
          "venue in one crash month, chosen because its archive "
          "survived, candle closes not quotes, and the spec's source "
          "set is unchanged; traded volume is a scale, never depth "
          "or slippage; stated sizes are declared hypotheses, not a "
          "flow distribution; overlapping exits, successor "
          "behaviour, L1 fees and any real delay distribution remain "
          "unmeasured.")


if __name__ == "__main__":
    main()

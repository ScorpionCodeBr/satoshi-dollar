#!/usr/bin/env python3
"""WP3 tests (PHASE1_PLAN.md WP3; DLC_ORACLE_SPEC.md sections 5.2-5.4, 8).

Every number here is a spec section 8 vector or a cross-check against
`simulate.py`. Standard library only; run with:

    python3 -m unittest discover -s tests -v

No network calls, no keys, no funds.
"""
import hashlib
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "..",
    ),
)

import bip340  # noqa: E402
import oracle  # noqa: E402
import simulate  # noqa: E402

ZERO32 = bytes(32)
SECRET_3 = bytes.fromhex("00" * 31 + "03")
SECRET_1 = bytes.fromhex("00" * 31 + "01")
SECRET_2 = bytes.fromhex("00" * 31 + "02")


def _demo_vault():
    user_pk = bip340.compressed_pubkey(SECRET_1)
    hp_pk = bip340.compressed_pubkey(SECRET_2)
    created_at = 1796000000
    p0_cents = 9_000_000
    mint_cents = 1_000_000
    vid = oracle.vault_id(user_pk, hp_pk, p0_cents, mint_cents, created_at)
    return vid.hex(), p0_cents


def _demo_attestation(price_cents=7_650_000,
                      attestation_type="settlement"):
    vid, p0 = _demo_vault()
    secret = bytes.fromhex("11" * 32)
    pub = bip340.pubkey_from_secret(secret)
    att = oracle.build_attestation(
        oracle_secret=secret,
        oracle_set_id_hex=oracle.oracle_set_id(pub).hex(),
        vault_id_hex=vid,
        attestation_type=attestation_type,
        price_cents=price_cents,
        twap_start=1796000000,
        twap_end=1796003600,
        sources=["binance", "coinbase", "kraken", "bitstamp"],
    )
    return att, pub, p0, 1796003600


class TestBip340(unittest.TestCase):
    """BIP340, cross-checked against the Rust `secp256k1` 0.31 crate;
    vector 0 is also the official BIP340 test vector."""

    def test_vector_0_matches_rust_secp256k1(self):
        self.assertEqual(
            bip340.pubkey_from_secret(SECRET_3).hex(),
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
        )
        sig = bip340.schnorr_sign(SECRET_3, ZERO32, ZERO32)
        self.assertEqual(
            sig.hex(),
            "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
            "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0",
        )
        self.assertTrue(
            bip340.schnorr_verify(bip340.pubkey_from_secret(SECRET_3), ZERO32, sig)
        )

    def test_second_vector_matches_rust_secp256k1(self):
        msg = bytes.fromhex(
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        )
        self.assertEqual(
            bip340.pubkey_from_secret(SECRET_1).hex(),
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        sig = bip340.schnorr_sign(SECRET_1, msg, ZERO32)
        self.assertEqual(
            sig.hex(),
            "75f4035bd711ea0a2ddfe38eb0fee4b9448dcbd09e92cb78d559401452c1edf4ed"
            "5af808fc7c1669c13b5f4ee60f94732d9a2985dad43692cf14474cd7839576",
        )
        self.assertTrue(
            bip340.schnorr_verify(bip340.pubkey_from_secret(SECRET_1), msg, sig)
        )

    def test_verify_rejects_tampered_signature_and_message(self):
        msg = hashlib.sha256(b"attestation").digest()
        sig = bip340.schnorr_sign(SECRET_1, msg, ZERO32)
        pub = bip340.pubkey_from_secret(SECRET_1)
        self.assertTrue(bip340.schnorr_verify(pub, msg, sig))
        bad = bytearray(sig)
        bad[63] ^= 1
        self.assertFalse(bip340.schnorr_verify(pub, msg, bytes(bad)))
        self.assertFalse(
            bip340.schnorr_verify(pub, hashlib.sha256(b"other").digest(), sig)
        )
        self.assertFalse(bip340.schnorr_verify(pub, msg, b"\x00" * 64))

    def test_random_aux_rand_still_verifies(self):
        msg = hashlib.sha256(b"live").digest()
        sig = bip340.schnorr_sign(SECRET_2, msg)  # fresh randomness
        self.assertTrue(
            bip340.schnorr_verify(bip340.pubkey_from_secret(SECRET_2), msg, sig)
        )


class TestMedian(unittest.TestCase):
    """Median + discard, spec sections 5.2 / 8, vs simulate.py."""

    def test_vectors_match_simulate_py(self):
        cases = [
            ({"binance": 90000, "coinbase": 90000, "kraken": 90000,
              "bitstamp": 94500}, 90000),
            ({"binance": 90000, "coinbase": 90000, "kraken": 91800,
              "bitstamp": 91800}, 90900),
            # 90,000/90,000/88,200/88,200 also left: the median 89,100
            # is 1.01% from every venue, so the discard empties the set
            # and AUD-15 refuses it (its +2% twin stays, at 0.99%).
            # The 2-2 contested vector (90,000/90,000/94,500/94,500)
            # left this list in the AUD-15 remediation: the oracle now
            # refuses it instead of attesting the unfiltered median.
            # simulate.py landed the same fail-closed rule at
            # integration (2026-12-17); contested inputs refuse in both.
            ({"binance": 90000, "coinbase": 91800, "kraken": 91800,
              "bitstamp": 91800}, 91800),
        ]
        for prices, expected in cases:
            price, _, _, fallback = oracle.attested_median(prices)
            sim_price, _, sim_fallback = simulate.attested_median(
                list(prices.values())
            )
            self.assertEqual(price, expected)
            self.assertEqual(price, sim_price)
            self.assertEqual(fallback, sim_fallback)

    def test_frozen_sources_crash_case(self):
        # Two frozen at $90,000, two honest at $63,000: the discard
        # empties the set.  The old rule attested $76,500 (+21.43%);
        # AUD-15 fail-closed means there is no price at all.
        prices = {"binance": 90000, "coinbase": 90000,
                  "kraken": 63000, "bitstamp": 63000}
        with self.assertRaises(oracle.SourceDisagreementError):
            oracle.attested_median(prices)
        with self.assertRaises(oracle.SourceDisagreementError):
            oracle.attested_median({"binance": 90000, "coinbase": 90000,
                                    "kraken": 94500, "bitstamp": 94500})

    def test_source_set_gate_fails_today_and_says_so(self):
        ok, reasons = oracle.source_set_gate()
        self.assertFalse(ok)          # 3 reachable CEXs, 1 kind
        self.assertEqual(len(reasons), 2)
        heterogeneous = {f"s{i}": {"kind": "cex" if i < 3 else "dex",
                                   "reachable": True} for i in range(5)}
        self.assertEqual(oracle.source_set_gate(heterogeneous), (True, []))

    def test_one_frozen_source_is_harmless(self):
        prices = {"binance": 90000, "coinbase": 63000,
                  "kraken": 63000, "bitstamp": 63000}
        price, _, discarded, fallback = oracle.attested_median(prices)
        self.assertEqual(price, 63000)
        self.assertFalse(fallback)
        self.assertEqual(discarded, ["binance"])

    def test_spread_amplification_case(self):
        # Honest $89,000/$90,000/$91,000 with the middle pushed used
        # to attest +0.84% from two survivors.  Fewer than three sane
        # venues is now no price, not a thinner median.
        prices = {"binance": 89000, "coinbase": 90504, "kraken": 91000}
        with self.assertRaises(oracle.SourceDisagreementError):
            oracle.attested_median(prices)

    def test_requires_at_least_one_source(self):
        with self.assertRaises(ValueError):
            oracle.attested_median({})

    def test_median_refuses_non_finite_or_coerced_prices(self):
        # Premise check 2026-12-13: a NaN source poisoned the
        # median silently (discard kept nothing, fallback attested
        # NaN) and a bool counted as $1.00.
        for bad in (float("nan"), float("inf"), True, 0, -90000,
                    "90000"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                oracle.attested_median(
                    {"coinbase": 90000, "kraken": 90000,
                     "bitstamp": bad})


class TestExchangeFeedStrictness(unittest.TestCase):
    """Exchange payloads are signing inputs (spec section 5.2).

    Premise check 2026-12-13: plain json.loads kept the last of
    duplicated keys and accepted NaN/Infinity, and float()/int()
    coerced the rest -- True attested as a $1.00 source, "nan" as
    NaN, a float candle timestamp truncated, and a repeated candle
    timestamp kept whichever close came last in dict()."""

    def _with_payload(self, payload, fn):
        original = oracle._http_get_json
        oracle._http_get_json = lambda url, timeout=15: payload
        try:
            return fn()
        finally:
            oracle._http_get_json = original

    def test_http_json_refuses_duplicates_constants_and_oversize(self):
        class FakeHeaders:
            def get_content_type(self):
                return "application/json"

        class FakeResponse:
            def __init__(self, body, url="https://example.invalid/"):
                self.body = body
                self.url = url
                self.status = 200
                self.headers = FakeHeaders()
                self.offset = 0

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def geturl(self):
                return self.url

            def read(self, limit=-1):
                if limit < 0:
                    limit = len(self.body) - self.offset
                chunk = self.body[self.offset:self.offset + limit]
                self.offset += len(chunk)
                return chunk

        original = oracle._open_venue
        try:
            for body in (b'{"last": "90000", "last": "1"}',
                         b'{"last": NaN}',
                         b'{"last": Infinity}',
                         b'{"last": 1e999}',
                         b'{"last": "\xff"}',
                         b'{"last": "90000"}' + b" " * 5_000_001):
                oracle._open_venue = (
                    lambda req, timeout, body=body: FakeResponse(
                        body, url=req.full_url))
                with self.assertRaises(ValueError, msg=body[:40]):
                    oracle._http_get_json("https://example.invalid/")
            oracle._open_venue = (
                lambda req, timeout: FakeResponse(
                    b'{"last": "90000"}', url=req.full_url))
            self.assertEqual(
                oracle._http_get_json("https://example.invalid/"),
                {"last": "90000"})
        finally:
            oracle._open_venue = original

    def test_http_json_deep_nesting_refuses_by_name(self):
        # Round 59: a venue payload nested 50k deep made
        # json.loads raise RecursionError, which escaped
        # _strict_json_loads and _http_get_json raw -- every
        # caller of the venue path refuses by name with
        # ValueError (attest.py's loaders already convert the
        # same shape), so third-party bytes crashed the fetch
        # instead of refusing as a missing/bad source.
        for text in ("[" * 50000 + "]" * 50000,
                     '{"a":' * 20000 + "1" + "}" * 20000):
            with self.assertRaises(ValueError, msg=text[:20]):
                oracle._strict_json_loads(text)

    def test_http_transport_refuses_redirects_and_slow_drip(self):
        # Premise check 2026-12-14: urlopen followed redirects, so
        # a 30x to another host serving a plausible shape attested
        # as the venue (reproduced: redirected Coinbase -> $1.00),
        # and one read() under a per-recv timeout let a slow-drip
        # body hold the producer past the nominal timeout.
        handler = oracle._NoRedirectHandler()
        self.assertIsNone(handler.redirect_request(
            None, None, 302, "Found", {},
            "https://attacker.invalid/price"))

        class FakeHeaders:
            def __init__(self, content_type="application/json"):
                self.content_type = content_type

            def get_content_type(self):
                return self.content_type

        class FakeResponse:
            def __init__(self, url, status=200,
                         content_type="application/json", chunks=()):
                self.url = url
                self.status = status
                self.headers = FakeHeaders(content_type)
                self.chunks = list(chunks)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def geturl(self):
                return self.url

            def read1(self, limit=-1):
                return self.chunks.pop(0) if self.chunks else b""

        url = "https://api.coinbase.com/v2/prices/BTC-USD/spot"
        good = b'{"data": {"base": "BTC", "currency": "USD",' \
               b' "amount": "90000"}}'
        cases = [
            FakeResponse("https://attacker.invalid/price",
                         chunks=[good]),
            FakeResponse(url, status=302, chunks=[good]),
            FakeResponse(url, content_type="text/html",
                         chunks=[good]),
        ]
        original_open = oracle._open_venue
        original_time = oracle.time
        try:
            for response in cases:
                oracle._open_venue = (
                    lambda req, timeout, response=response: response)
                with self.assertRaises(ValueError):
                    oracle._http_get_json(url)
            # Slow drip: each chunk arrives, but the total budget
            # is one deadline, not one timeout per chunk.
            clock = [1000.0]

            class DripResponse(FakeResponse):
                def read1(self, limit=-1):
                    clock[0] += 10.0
                    return b"{"

            oracle.time = type("FakeTime", (), {
                "monotonic": staticmethod(lambda: clock[0])})()
            oracle._open_venue = (
                lambda req, timeout: DripResponse(url))
            with self.assertRaises(ValueError):
                oracle._http_get_json(url, timeout=15)
            oracle.time = original_time
            with self.assertRaises(ValueError):
                oracle._http_get_json(
                    "http://api.coinbase.com/v2/prices/BTC-USD/spot")
            with self.assertRaises(ValueError):
                oracle._http_get_json(url, timeout=True)
        finally:
            oracle._open_venue = original_open
            oracle.time = original_time

    def test_spot_accepts_each_sources_real_shape(self):
        cases = [
            ("binance", {"symbol": "BTCUSDT", "price": "90000.50"},
             90000.50),
            ("coinbase",
             {"data": {"amount": "90000.50", "base": "BTC",
                       "currency": "USD"}},
             90000.50),
            ("kraken",
             {"error": [], "result": {"XXBTZUSD": {"c": ["90000.5", "1"]}}},
             90000.50),
            ("bitstamp", {"last": "90000.50"}, 90000.50),
        ]
        for source, payload, expected in cases:
            price = self._with_payload(
                payload, lambda source=source: oracle.fetch_spot(source))
            self.assertEqual(price, expected, source)

    def test_spot_refuses_coerced_or_wrong_pair_payloads(self):
        cases = [
            ("bitstamp", {"last": True}),
            ("bitstamp", {"last": "nan"}),
            ("bitstamp", {"last": "inf"}),
            ("bitstamp", {"last": "-5"}),
            ("bitstamp", {"last": " 90000"}),
            ("bitstamp", {"last": "90_000"}),
            ("bitstamp", {"last": 0}),
            ("bitstamp", ["90000"]),
            ("binance", {"symbol": "ETHUSDT", "price": "3000"}),
            ("coinbase", {"data": {"amount": "3000", "base": "ETH",
                                   "currency": "USD"}}),
            ("kraken", {"error": ["EQuery:Unknown asset pair"],
                        "result": {"XXBTZUSD": {"c": ["90000", "1"]}}}),
            ("kraken", {"error": [], "result": {"XXBTZUSD": {"c": []}}}),
        ]
        for source, payload in cases:
            with self.assertRaises(ValueError, msg=repr(payload)):
                self._with_payload(
                    payload,
                    lambda source=source: oracle.fetch_spot(source))

    def test_candles_accept_real_shapes_and_refuse_coercion(self):
        # Expected stamps are close instants, open + 60s
        # (TestCandleCloseStamping), not the payload's open times.
        good = [
            ("kraken",
             {"error": [], "result": {"XXBTZUSD": [
                 [1796000000, "1", "1", "1", "90000.5", "1", "1", 1],
                 [1796000060, "1", "1", "1", "90100.5", "1", "1", 1]]}},
             [(1796000060, 90000.5), (1796000120, 90100.5)]),
            ("coinbase",
             [[1796000060, 1, 1, 1, 90100.5, 1],
              [1796000000, 1, 1, 1, 90000.5, 1]],
             [(1796000060, 90000.5), (1796000120, 90100.5)]),
            ("bitstamp",
             {"data": {"pair": "BTC/USD", "ohlc": [
                 {"timestamp": "1796000000", "close": "90000.50"},
                 {"timestamp": "1796000060", "close": "90100.50"}]}},
             [(1796000060, 90000.5), (1796000120, 90100.5)]),
        ]
        for source, payload, expected in good:
            rows = self._with_payload(
                payload,
                lambda source=source: oracle.fetch_candles(source, 10))
            self.assertEqual(rows, expected, source)
        bad = [
            # Repeated timestamp: dict() used to keep the last close.
            ("bitstamp", {"data": {"ohlc": [
                {"timestamp": "1796000000", "close": "90000"},
                {"timestamp": "1796000000", "close": "1"}]}}),
            ("bitstamp", {"data": {"ohlc": [
                {"timestamp": True, "close": "90000"}]}}),
            ("bitstamp", {"data": {"ohlc": [
                {"timestamp": 1796000000.9, "close": "90000"}]}}),
            ("bitstamp", {"data": {"ohlc": [
                {"timestamp": "1796000000", "close": "nan"}]}}),
            ("coinbase", [[1796000000, 1, 1, 1, float("nan"), 1]]),
            ("kraken", {"error": [], "result": {"XXBTZUSD": [
                [1796000000, "1", "1", "1"]]}}),
        ]
        for source, payload in bad:
            with self.assertRaises(ValueError, msg=repr(payload)):
                self._with_payload(
                    payload,
                    lambda source=source: oracle.fetch_candles(source, 10))

    def test_verify_files_refuse_duplicate_keys(self):
        # verify / verify-outcome used plain json.load: a file
        # carrying the price twice verified at the last value.
        import tempfile
        from types import SimpleNamespace

        import attest
        att, pub, p0, _ = _demo_attestation()
        raw = json.dumps(att)
        duplicated = raw.replace(
            '"price_usd_cents": 7650000',
            '"price_usd_cents": 1, "price_usd_cents": 7650000')
        self.assertNotEqual(duplicated, raw)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "attestation.json")
            with open(path, "w") as f:
                f.write(duplicated)
            with self.assertRaises(SystemExit):
                attest.cmd_verify(SimpleNamespace(
                    file=path, oracle_pubkey=pub.hex(), p0_cents=p0))
            with open(path, "w") as f:
                f.write("[1, 2]")
            with self.assertRaises(SystemExit):
                attest.cmd_verify(SimpleNamespace(
                    file=path, oracle_pubkey=pub.hex(), p0_cents=p0))
            outcome_path = os.path.join(tmp, "outcome.json")
            announcement_path = os.path.join(tmp, "announcement.json")
            with open(outcome_path, "w") as f:
                f.write("{}")
            with open(announcement_path, "w") as f:
                f.write('{"nonce_point": "00", "nonce_point": "11"}')
            with self.assertRaises(SystemExit):
                attest.cmd_verify_outcome(SimpleNamespace(
                    file=outcome_path, announcement=announcement_path,
                    p0_cents=p0))


class TestCandleCloseStamping(unittest.TestCase):
    """A 1-minute candle close exists at open + 60s, never at open.

    Every venue here labels a candle by its open time, and
    `fetch_candles` used to keep that stamp on the close, so the
    bootstrap backdated each close by a minute: the signed
    [start, end] window actually held the closes observed in
    (start, end + 60], the in-progress candle's partial close
    entered as the window's last point, and the freshness bound
    was judged on a stamp 60s older than the newest price in the
    window. A live `sample` row is stamped at its observation
    instant, so close-stamping is also what makes the two series
    one series. (The March 2020 backtest already stamps closes
    this way and named the live bootstrap's stamp a residual.)
    """

    OPEN = 1795999980  # minute-aligned

    @staticmethod
    def _payload(source, candles):
        """`candles` is [(open_ts, close)] in the venue's own shape."""
        if source == "kraken":
            return {"error": [], "result": {"XXBTZUSD": [
                [ts, "1", "1", "1", str(close), "1", "1", 1]
                for ts, close in candles]}}
        if source == "coinbase":  # newest first
            return [[ts, 1, 1, 1, close, 1]
                    for ts, close in reversed(candles)]
        return {"data": {"pair": "BTC/USD", "ohlc": [
            {"timestamp": str(ts), "close": str(close)}
            for ts, close in candles]}}

    def _with_clock_and_payloads(self, now, payloads, fn):
        from types import SimpleNamespace
        original_http, original_time = oracle._http_get_json, oracle.time

        def fake_http(url, timeout=15):
            for source, payload in payloads.items():
                if source in url:
                    return payload
            raise AssertionError(f"unexpected fetch: {url}")

        oracle._http_get_json = fake_http
        oracle.time = SimpleNamespace(
            time=lambda: float(now), monotonic=lambda: 0.0)
        try:
            return fn()
        finally:
            oracle._http_get_json = original_http
            oracle.time = original_time

    def test_close_is_stamped_at_open_plus_sixty(self):
        candles = [(self.OPEN, 90000.5), (self.OPEN + 60, 90100.5)]
        for source in ("kraken", "coinbase", "bitstamp"):
            rows = self._with_clock_and_payloads(
                self.OPEN + 180, {source: self._payload(source, candles)},
                lambda source=source: oracle.fetch_candles(source, 10))
            self.assertEqual(
                rows,
                [(self.OPEN + 60, 90000.5), (self.OPEN + 120, 90100.5)],
                source)

    def test_in_progress_and_future_candles_never_enter(self):
        # Now sits mid-minute: the candle opened at OPEN + 120 has
        # no close yet (its payload "close" is the last trade so
        # far), and a future-dated candle has no close at all.
        # Neither is a sample; the closed minutes still are.
        candles = [(self.OPEN, 90000.0), (self.OPEN + 60, 90100.0),
                   (self.OPEN + 120, 45000.0),
                   (self.OPEN + 3600, 46000.0)]
        for source in ("kraken", "coinbase", "bitstamp"):
            rows = self._with_clock_and_payloads(
                self.OPEN + 150, {source: self._payload(source, candles)},
                lambda source=source: oracle.fetch_candles(source, 10))
            self.assertEqual(
                rows,
                [(self.OPEN + 60, 90000.0), (self.OPEN + 120, 90100.0)],
                source)
        # Boundary: a candle whose close instant is exactly now
        # has closed, and is kept.
        rows = self._with_clock_and_payloads(
            self.OPEN + 180, {"kraken": self._payload("kraken", candles)},
            lambda: oracle.fetch_candles("kraken", 10))
        self.assertEqual(rows[-1], (self.OPEN + 180, 45000.0))

    def test_bootstrap_window_holds_the_minutes_it_signs(self):
        # 61 closed candles, closes falling $90,000 -> $84,000,
        # plus the in-progress minute already printing $45,000.
        # The signable hour is [end - 3600, end] over the closed
        # closes alone: TWAP $87,000 exactly, ending 30s ago.
        # Open-stamping signed the same [start, end] labels over
        # prices observed a minute later, with the partial
        # $45,000 close as the window's last point.
        end = self.OPEN + 3660
        candles = [(end - 3660 + 60 * i, 90000.0 - 100 * i)
                   for i in range(61)]
        candles.append((end, 45000.0))  # in progress at end + 30
        payloads = {source: self._payload(source, candles)
                    for source in ("kraken", "coinbase", "bitstamp")}
        samples, evidence = self._with_clock_and_payloads(
            end + 30, payloads, lambda: oracle.fetch_minute_medians(90))
        found = oracle.latest_full_window(samples)
        self.assertIsNotNone(found)
        start, window_end, window = found
        self.assertEqual((start, window_end), (end - 3600, end))
        self.assertEqual(window[0], (end - 3600, 90000.0))
        self.assertEqual(window[-1], (end, 84000.0))
        self.assertNotIn(45000.0, [price for _ts, price in samples])
        self.assertEqual(oracle.twap(samples, start, window_end), 87000.0)
        # Freshness is judged on the newest close actually in the
        # window, 30s old here -- not on a backdated stamp.
        self.assertEqual(end + 30 - window_end, 30)
        # Evidence stamps move with the samples, so bootstrap rows
        # still find their minute's provenance by timestamp.
        self.assertEqual(
            sorted(e["ts"] for e in evidence if not e.get("skipped")),
            [ts for ts, _price in samples])


class TestTwap(unittest.TestCase):
    """TWAP, spec sections 5.2 / 8, vs simulate.py."""

    @staticmethod
    def _crash_hour_samples():
        # Linear crash $90,000 -> $63,000, one sample per minute, 61 points.
        return [(i * 60, 90000 - 450 * i) for i in range(61)]

    def test_crash_hour_attests_76500(self):
        samples = self._crash_hour_samples()
        self.assertEqual(oracle.twap(samples, 0, 3600), 76500)
        self.assertEqual(
            oracle.twap(samples, 0, 3600),
            simulate.twap_of_linear_move(90000, 63000),
        )

    def test_15_minute_twap_is_66375(self):
        self.assertEqual(oracle.twap(self._crash_hour_samples(), 2700, 3600), 66375)

    def test_flat_price_is_the_price(self):
        samples = [(i * 60, 46500) for i in range(61)]
        self.assertEqual(oracle.twap(samples, 0, 3600), 46500)

    def test_rejects_uncovered_window(self):
        samples = [(i * 60, 90000) for i in range(30)]
        with self.assertRaises(ValueError):
            oracle.twap(samples, 0, 3600)

    def test_density_refuses_two_sample_window(self):
        # Premise check 2026-12-13: two endpoint samples attested the
        # crash-hour $76,500 as a "1-hour TWAP" (spec section 5.2
        # requires 60+ samples); whoever controls the endpoints
        # would control the price.
        samples = [(0, 90000.0), (3600, 63000.0)]
        with self.assertRaises(ValueError):
            oracle.require_twap_density(samples, 0, 3600)

    def test_density_refuses_hole_despite_enough_samples(self):
        # 60+ samples clustered at the edges with a 25-minute hole:
        # count passes, the gap must not.
        samples = [(t, 90000.0) for t in range(0, 1801, 30)]
        samples += [(t, 63000.0) for t in range(3300, 3601, 30)]
        self.assertGreaterEqual(len(samples), 60)
        with self.assertRaises(ValueError):
            oracle.require_twap_density(samples, 0, 3600)

    def test_density_accepts_per_minute_and_one_missed_minute(self):
        oracle.require_twap_density(self._crash_hour_samples(), 0, 3600)
        samples = [(i * 60, 90000.0) for i in range(61) if i != 30]
        oracle.require_twap_density(samples, 0, 3600)

    def test_density_counts_distinct_timestamps_only(self):
        # Duplicated rows cannot inflate the count past the spec floor.
        samples = [(0, 90000.0)] * 59 + [(3600, 63000.0)]
        with self.assertRaises(ValueError):
            oracle.require_twap_density(samples, 0, 3600)

    def test_density_refuses_duplicate_timestamp_price(self):
        # Premise check 2026-12-13: density counted distinct
        # stamps, but twap() trapezoided through both prices at a
        # repeated stamp — one appended row at twice the price
        # moved a flat $90,000 hour to $90,750 (more than one
        # 0.5% CET step). The signing gate refuses the set.
        samples = [(i * 60, 90000.0) for i in range(61)]
        self.assertEqual(
            oracle.twap(sorted(samples + [(3600, 180000.0)]), 0, 3600),
            90750.0)
        with self.assertRaises(ValueError):
            oracle.require_twap_density(
                samples + [(3600, 180000.0)], 0, 3600)
        with self.assertRaises(ValueError):
            oracle.require_twap_density(
                samples + [(1800, 90000.0)], 0, 3600)

    def test_density_refuses_malformed_samples(self):
        base = [(i * 60, 90000.0) for i in range(61)]
        for bad in [(1800.0, 90000.0), (True, 90000.0),
                    (1800, float("nan")), (1800, float("inf")),
                    (1800, 0.0), (1800, -90000.0), (1800, True),
                    (1800, "90000")]:
            samples = [s for s in base if s[0] != 1800] + [bad]
            with self.assertRaises(ValueError, msg=repr(bad)):
                oracle.require_twap_density(samples, 0, 3600)

    def test_sample_loader_refuses_coerced_rows(self):
        # The CLI loader used to int()/float() whatever it read:
        # bool ts -> 1, float ts truncated, string price, NaN,
        # duplicated JSON keys keeping the last value, and a
        # repeated timestamp carrying two prices all loaded.
        import tempfile
        import attest
        good = ('{"ts": 1796000000, "median_usd": 90000, '
                '"source": "candle-bootstrap", '
                '"sources": ["bitstamp", "coinbase", "kraken"], '
                '"discarded": [], "fallback": false}')
        bad_rows = [
            '{"ts": true, "median_usd": 90000}',
            '{"ts": 1796000060.9, "median_usd": 90000}',
            '{"ts": 1796000060, "median_usd": "90000"}',
            '{"ts": 1796000060, "median_usd": NaN}',
            '{"ts": 1796000060, "median_usd": Infinity}',
            # Float-overflow: valid JSON syntax, inf past
            # parse_constant, in a field no check reads.
            '{"ts": 1796000060, "median_usd": 90000, '
            '"note": 1e999}',
            '{"ts": 1796000060, "ts": 1796000120, '
            '"median_usd": 90000}',
            '{"ts": 1796000000, "median_usd": 180000}',
            '[1796000060, 90000]',
        ]
        original = attest.SAMPLES_FILE
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "samples.jsonl")
                attest.SAMPLES_FILE = path
                with open(path, "w") as f:
                    f.write(good + "\n")
                self.assertEqual(
                    attest._load_samples(), [(1796000000, 90000.0)])
                for bad in bad_rows:
                    with open(path, "w") as f:
                        f.write(good + "\n" + bad + "\n")
                    with self.assertRaises(SystemExit, msg=bad):
                        attest._load_samples()
        finally:
            attest.SAMPLES_FILE = original

    def test_bounded_json_loader_refuses_float_overflow(self):
        # 1e999 is valid JSON syntax overflowing float to inf;
        # parse_constant alone never sees it (premise 2026-12-14).
        import tempfile
        import attest
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "attestation.json")
            with open(path, "w") as f:
                f.write('{"price_cents": 1e999}')
            with self.assertRaises(ValueError):
                attest._read_json_bounded(path)
            with open(path, "w") as f:
                f.write('{"price_cents": 9000000}')
            self.assertEqual(attest._read_json_bounded(path),
                             {"price_cents": 9000000})

    def test_signed_sources_come_from_sample_provenance(self):
        # Premise check 2026-12-14: cmd_attest and cmd_attest_outcome
        # signed a hardcoded [coinbase, kraken, bitstamp] whatever
        # the samples came from — 61 rows with no provenance at all
        # loaded and signed as "3 of 4 present". Now every row must
        # carry provenance with at least 3 known sources present,
        # and the signed list is the intersection over the window.
        import tempfile
        import attest
        base = 1796000000
        # median_usd is the median of the kept prices (90005),
        # the only value `sample` can write for this row.
        live = {"ts": base, "median_usd": 90005,
                "sources": {"coinbase": 90000, "kraken": 90010},
                "discarded": ["bitstamp"], "fallback": False}
        bad_rows = [
            {"ts": base + 60, "median_usd": 90000},
            {"ts": base + 60, "median_usd": 90000,
             "source": "candle-bootstrap"},
            {"ts": base + 60, "median_usd": 90000,
             "sources": ["coinbase", "kraken"]},
            {"ts": base + 60, "median_usd": 90000,
             "sources": ["coinbase", "coinbase", "kraken"]},
            {"ts": base + 60, "median_usd": 90000,
             "sources": ["coinbase", "kraken", "made-up"]},
            {"ts": base + 60, "median_usd": 90000,
             "sources": {"coinbase": 90000, "kraken": 90000},
             "discarded": ["coinbase"]},
            {"ts": base + 60, "median_usd": 90000,
             "sources": ["coinbase", "kraken", "bitstamp"],
             "discarded": ["binance"]},
            {"ts": base + 60, "median_usd": 90000,
             "sources": {"coinbase": "90000", "kraken": 90000,
                         "bitstamp": 90000}},
            # Premise check 2026-12-14: provenance shape was
            # judged, never its arithmetic -- every recorded
            # source at $90,000 with median_usd $50,000 loaded
            # and would sign a $50,000 TWAP. The loader now
            # re-derives the row the writers produce.
            {"ts": base + 60, "median_usd": 50000,
             "sources": {"coinbase": 90000, "kraken": 90000,
                         "bitstamp": 90000},
             "discarded": [], "fallback": False},
            # Median matches, but kept prices spread wider
            # than 1% discard survivors can spread.
            {"ts": base + 60, "median_usd": 90000,
             "sources": {"coinbase": 50000, "kraken": 90000,
                         "bitstamp": 130000},
             "discarded": [], "fallback": False},
            # Fallback with sources kept, and fallback with
            # only three present (the discard cannot empty a
            # three-source kept set), are shapes no writer
            # produces.
            {"ts": base + 60, "median_usd": 90000,
             "sources": {"coinbase": 90000, "kraken": 90000,
                         "bitstamp": 90000},
             "discarded": ["binance"], "fallback": True},
            {"ts": base + 60, "median_usd": 76500,
             "sources": {},
             "discarded": ["coinbase", "kraken", "bitstamp"],
             "fallback": True},
            {"ts": base + 60, "median_usd": 76500,
             "sources": ["coinbase", "kraken", "bitstamp"],
             "discarded": ["coinbase", "kraken", "bitstamp"],
             "fallback": True},
            # Non-fallback row keeping nothing.
            {"ts": base + 60, "median_usd": 90000,
             "sources": {},
             "discarded": ["coinbase", "kraken", "bitstamp"],
             "fallback": False},
        ]
        original = attest.SAMPLES_FILE
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "samples.jsonl")
                attest.SAMPLES_FILE = path
                with open(path, "w") as f:
                    f.write(json.dumps(live) + "\n")
                rows = attest._load_samples_with_sources()
                # Present = kept + discarded.
                self.assertEqual(
                    rows, [(base, 90005.0,
                            frozenset({"coinbase", "kraken",
                                       "bitstamp"}))])
                for bad in bad_rows:
                    with open(path, "w") as f:
                        f.write(json.dumps(live) + "\n")
                        f.write(json.dumps(bad) + "\n")
                    with self.assertRaises(SystemExit, msg=repr(bad)):
                        attest._load_samples_with_sources()
                # The one fallback shape a writer produces --
                # four present, none kept -- still loads (its
                # median is unverifiable: discarded prices are
                # not recorded).
                fallback_row = {
                    "ts": base, "median_usd": 76500, "sources": {},
                    "discarded": ["binance", "bitstamp",
                                  "coinbase", "kraken"],
                    "fallback": True}
                with open(path, "w") as f:
                    f.write(json.dumps(fallback_row) + "\n")
                self.assertEqual(
                    attest._load_samples_with_sources(),
                    [(base, 76500.0,
                      frozenset({"binance", "bitstamp",
                                 "coinbase", "kraken"}))])
        finally:
            attest.SAMPLES_FILE = original
        # Intersection over the window: binance present for only
        # part of the hour is not signed; rotation that leaves
        # fewer than 3 in common refuses even though every minute
        # individually had 3.
        rows = [(i * 60, 90000.0,
                 frozenset({"coinbase", "kraken", "bitstamp"}
                           | ({"binance"} if i < 30 else set())))
                for i in range(61)]
        self.assertEqual(
            attest._window_sources(rows, 0, 3600),
            ["bitstamp", "coinbase", "kraken"])
        rotating = [(i * 60, 90000.0,
                     frozenset({"coinbase", "kraken", "bitstamp"})
                     if i < 30 else
                     frozenset({"coinbase", "kraken", "binance"}))
                    for i in range(61)]
        with self.assertRaises(SystemExit):
            attest._window_sources(rotating, 0, 3600)

    def test_latest_full_window_sparse_span_is_not_walked(self):
        # Regression 2026-12-31: the scan stepped `end` back one
        # minute at a time, so its cost was the timestamp span, not
        # the sample count -- two samples ~11 years apart took 23 s
        # to answer None. The answer must come from the samples
        # present: None here, and the far hour found when it exists.
        far = 6_000_000 * 60
        started = time.perf_counter()
        self.assertIsNone(
            oracle.latest_full_window([(0, 46000.0), (far, 47000.0)]))
        # The pre-fix scan needed ~23 s for this span; the bound is
        # generous for a loaded machine and still orders of
        # magnitude below the span-walking cost.
        self.assertLess(time.perf_counter() - started, 2.0)
        samples = [(0, 45000.0)] + [(far + i * 60, 47000.0)
                                    for i in range(61)]
        found = oracle.latest_full_window(samples)
        self.assertIsNotNone(found)
        start, end, window = found
        self.assertEqual((start, end), (far, far + 3600))
        self.assertEqual(len(window), 61)

    def test_latest_full_window_gappy_history_is_not_quadratic(self):
        # Regression 2026-12-31: building the grid per candidate
        # start cost candidates x window steps -- a gappy 60k-minute
        # history under a 10 h window took ~5.9 s to answer None.
        # The run scan over the present timestamps is linear: same
        # None, orders of magnitude faster.
        samples = [(i * 60, 46000.0) for i in range(60_000)]
        samples = [s for j, s in enumerate(samples)
                   if j % 600 != 599]
        started = time.perf_counter()
        self.assertIsNone(
            oracle.latest_full_window(samples, 36_000))
        self.assertLess(time.perf_counter() - started, 2.0)

    def test_latest_full_window_skips_gappy_edges(self):
        # 90 minutes with a gap in the middle: the latest fully
        # covered hour is the 61 minutes after the gap.
        samples = [(i * 60, 46000.0) for i in range(30)]
        samples += [(i * 60, 47000.0) for i in range(31, 92)]
        found = oracle.latest_full_window(samples)
        self.assertIsNotNone(found)
        start, end, window = found
        self.assertEqual(end - start, 3600)
        self.assertEqual(len(window), 61)
        self.assertEqual(window[0][0], 31 * 60)
        self.assertEqual(window[-1][0], 91 * 60)

    def test_settle_at_attested_crash_hour_pays_8235_29(self):
        # Section 8 staleness vector: attested $76,500, true $63,000.
        result = simulate.settle_at_attested(10000, 90000, 76500, 63000)
        self.assertEqual(round(result["user_usd"], 2), 8235.29)
        self.assertAlmostEqual(result["user_loss_frac"], 0.1765, places=4)


class TestAttestation(unittest.TestCase):
    """Attestation build + verify, spec section 5.3."""

    def test_canonical_and_verifies(self):
        att, pub, p0, now = _demo_attestation()
        self.assertEqual(oracle.verify_attestation(att, pub, p0, now=now), [])
        raw = oracle.canonical_message(att)
        unsigned = {k: v for k, v in att.items() if k != "signature"}
        self.assertEqual(
            raw,
            json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode(),
        )
        self.assertNotIn(b" ", raw)

    def test_rejects_tampered_price(self):
        att, pub, p0, now = _demo_attestation()
        att["price_usd_cents"] = 7_700_000
        failures = oracle.verify_attestation(att, pub, p0, now=now)
        self.assertTrue(any("signature" in f for f in failures))

    def test_rejects_out_of_range_price(self):
        att, pub, p0, now = _demo_attestation(price_cents=4_400_000)  # below 0.5x
        failures = oracle.verify_attestation(att, pub, p0, now=now)
        self.assertTrue(any("outside vault range" in f for f in failures))
        self.assertFalse(any("signature" in f for f in failures))

    def test_default_attestation_price_domain(self):
        # WP6: `default` attests a gap price below the floor and only
        # that; settlement types keep the in-range domain. The domains
        # are disjoint, so neither can be replayed as the other.
        att, pub, p0, now = _demo_attestation(
            price_cents=4_275_000, attestation_type="default")
        self.assertEqual(oracle.verify_attestation(att, pub, p0, now=now), [])
        for price in (4_500_000, 9_900_000):  # at floor / in range
            att, pub, p0, now = _demo_attestation(
                price_cents=price, attestation_type="default")
            failures = oracle.verify_attestation(att, pub, p0, now=now)
            self.assertTrue(any("not below the vault floor" in f
                                for f in failures), price)

    def test_odd_cent_p0_floor_is_the_grid_floor(self):
        # Premise check 2026-12-14: at an odd-cent P0, 0.5 * P0
        # falls between integer prices. The signer/verifier used
        # p0 // 2 as the inclusive settlement floor, but that cent
        # is below the CET grid's step-0 price (round-half-up), so
        # a settlement attestation there verified clean although
        # no CET settles it, and `default` refused the same price
        # as not below the floor — neither domain could book. The
        # floor is the grid floor, (p0 + 1) // 2, and the domains
        # partition the integer prices.
        p0 = 9_000_001
        self.assertEqual(oracle.vault_floor_cents(p0), 4_500_001)
        self.assertEqual(oracle.vault_floor_cents(p0),
                         oracle.cet_grid_price_cents(p0, 0))
        self.assertEqual(oracle.vault_floor_cents(9_000_000), 4_500_000)
        self.assertIsNone(oracle.nearest_cet_step(4_500_000, p0))
        self.assertEqual(oracle.nearest_cet_step(4_500_001, p0), 0)
        pub = bip340.pubkey_from_secret(SECRET_3)
        for price, attestation_type, clean in (
                (4_500_000, "settlement", False),
                (4_500_000, "default", True),
                (4_500_001, "settlement", True),
                (4_500_001, "default", False)):
            att = oracle.build_attestation(
                oracle_secret=SECRET_3,
                oracle_set_id_hex=oracle.oracle_set_id(pub).hex(),
                vault_id_hex="ab" * 32,
                attestation_type=attestation_type,
                price_cents=price,
                twap_start=1796000000,
                twap_end=1796003600,
                sources=["binance", "coinbase", "kraken", "bitstamp"],
            )
            failures = oracle.verify_attestation(
                att, pub, p0, now=1796003600)
            self.assertEqual(failures == [], clean,
                             (price, attestation_type, failures))

    def test_rejects_stale_window(self):
        att, pub, p0, _ = _demo_attestation()
        failures = oracle.verify_attestation(att, pub, p0, now=1796003600 + 601)
        self.assertTrue(any("freshness" in f for f in failures))

    def test_rejects_too_few_sources(self):
        att, pub, p0, now = _demo_attestation()
        att["sources"] = ["binance", "coinbase"]
        # Re-sign so the signature check passes and only the source
        # check fires.
        secret = bytes.fromhex("11" * 32)
        msg = hashlib.sha256(oracle.canonical_message(att)).digest()
        att["signature"] = bip340.schnorr_sign(secret, msg, ZERO32).hex()
        failures = oracle.verify_attestation(att, pub, p0, now=now)
        self.assertTrue(any("sources" in f for f in failures))

    def _resign(self, att):
        msg = hashlib.sha256(oracle.canonical_message(att)).digest()
        att["signature"] = bip340.schnorr_sign(SECRET_3, msg, ZERO32).hex()
        return att

    def test_rejects_non_spec_twap_window(self):
        # Premise check 2026-12-13: the verifier required only that
        # the span match the declared window, so a signed 60-second
        # window (near-spot, no 1-hour TWAP protection) and a signed
        # 24-hour window (day-stale) both passed all four checks.
        # Spec section 5.3 fixes twap_window_seconds at 3600.
        for window in (60, 900, 86400):
            att, pub, p0, now = _demo_attestation()
            att["twap_window_seconds"] = window
            att["twap_start"] = att["twap_end"] - window
            self._resign(att)
            failures = oracle.verify_attestation(att, pub, p0, now=now)
            self.assertTrue(
                any("not the spec window" in f for f in failures),
                (window, failures))

    def test_rejects_duplicate_sources(self):
        # Same premise check: one source listed three times passed
        # as "3 of 4". The rule is 3 distinct sources.
        att, pub, p0, now = _demo_attestation()
        att["sources"] = ["coinbase", "coinbase", "coinbase"]
        self._resign(att)
        failures = oracle.verify_attestation(att, pub, p0, now=now)
        self.assertTrue(any("duplicate sources" in f for f in failures))
        self.assertTrue(any("distinct sources" in f for f in failures))

    def test_hostile_sources_list_failure_detail_is_bounded(self):
        # Round 75 (2026-12-31): the duplicate/unknown-source
        # diagnostics formatted the whole peer-supplied list -- a
        # 1,000,000-entry sources list produced ~72 MB of failure
        # text and ~0.7 s of string building on the refusal path.
        # The failures themselves are unchanged; only the diagnostic
        # rendering is bounded (first 8 + exact total), exactly as
        # for small lists.
        att, pub, p0, now = _demo_attestation()
        att["sources"] = ["x" * 32] * 100_000
        self._resign(att)
        failures = oracle.verify_attestation(att, pub, p0, now=now)
        dup = [f for f in failures if "duplicate sources" in f]
        unk = [f for f in failures if "unknown sources" in f]
        self.assertEqual(len(dup), 1)
        self.assertEqual(len(unk), 1)
        self.assertIn("(100000 total)", dup[0])
        self.assertIn("(100000 total)", unk[0])
        self.assertLess(sum(len(f) for f in failures), 10_000)

    def test_small_sources_list_failure_detail_is_exact(self):
        # Equivalence for the ordinary case: at most 8 entries render
        # exactly as before the bound was introduced.
        att, pub, p0, now = _demo_attestation()
        att["sources"] = ["coinbase", "coinbase", "coinbase"]
        self._resign(att)
        failures = oracle.verify_attestation(att, pub, p0, now=now)
        self.assertTrue(any(
            f == "duplicate sources: ['coinbase', 'coinbase', 'coinbase']"
            for f in failures), failures)

    def test_build_refuses_non_spec_window_and_sources(self):
        vid, p0 = _demo_vault()
        pub = bip340.pubkey_from_secret(SECRET_3)
        base = dict(
            oracle_secret=SECRET_3,
            oracle_set_id_hex=oracle.oracle_set_id(pub).hex(),
            vault_id_hex=vid, attestation_type="settlement",
            price_cents=7_650_000,
            twap_start=1796000000, twap_end=1796003600,
            sources=["coinbase", "kraken", "bitstamp"])
        with self.assertRaises(ValueError):
            oracle.build_attestation(
                **{**base, "twap_start": 1796003540,
                   "twap_window_seconds": 60})
        with self.assertRaises(ValueError):
            oracle.build_attestation(
                **{**base, "sources": ["coinbase"] * 3})
        with self.assertRaises(ValueError):
            oracle.build_attestation(
                **{**base, "sources": ["coinbase", "kraken"]})

    def test_verify_never_raises_on_malformed_input(self):
        # Premise check 2026-12-13: a non-object attestation raised
        # AttributeError and unhashable source entries raised
        # TypeError out of the verifier; the ledger re-verifies
        # recorded attestations inside status(), so hand-edited
        # state froze every transition instead of being flagged.
        att, pub, p0, now = _demo_attestation()
        for bad in (None, [], "attestation", 42):
            self.assertTrue(oracle.verify_attestation(
                bad, pub, p0, now=now))
        for sources in ([["coinbase"]], [None, None],
                        [{"name": "coinbase"}], "coinbase"):
            broken = dict(att, sources=sources)
            self._resign(broken) if all(
                isinstance(x, str) for x in sources) else None
            failures = oracle.verify_attestation(
                broken, pub, p0, now=now)
            self.assertTrue(any("sources" in f for f in failures),
                            sources)
        extra = dict(att, note="unaudited")
        self._resign(extra)
        self.assertTrue(any("field set" in f for f in
                            oracle.verify_attestation(
                                extra, pub, p0, now=now)))
        self.assertTrue(oracle.verify_attestation(
            dict(att, version=True), pub, p0, now=now))

    def test_rejects_wrong_oracle_key(self):
        att, _, p0, now = _demo_attestation()
        other_pub = bip340.pubkey_from_secret(bytes.fromhex("22" * 32))
        failures = oracle.verify_attestation(att, other_pub, p0, now=now)
        self.assertTrue(any("signature" in f for f in failures))

    def test_vault_id_encoding(self):
        # Same inputs as satd-vault's VaultTerms test (secrets 1 and 2,
        # P0 $90,000, M $10,000, created_at 1796000000). The Rust crate
        # hashes 33-byte compressed pubkeys + BE u64s.
        vid, _ = _demo_vault()
        self.assertEqual(len(vid), 64)
        user_pk = bip340.compressed_pubkey(SECRET_1)
        hp_pk = bip340.compressed_pubkey(SECRET_2)
        self.assertEqual(
            user_pk.hex(),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        self.assertTrue(hp_pk.hex().startswith("02"))
        self.assertEqual(len(hp_pk), 33)
        vid2 = oracle.vault_id(user_pk, hp_pk, 9_000_000, 1_000_000, 1796000000).hex()
        self.assertEqual(vid2, vid)


class TestBreaker(unittest.TestCase):
    """Circuit breaker, spec section 5.4, vs simulate.py."""

    def test_minus30_hour(self):
        # -30%/h crash: hour 1 TWAP $76,500 (from $90,000), hour 2 TWAP
        # $53,550 (window starts at $63,000). Reading (b) fires at the
        # second hourly check; reading (a) stays silent.
        reading = oracle.breaker_reading(76500, 53550, 63000)
        # (a) within-window: -15%, silent. (b) hour-over-hour: -30%, fires.
        self.assertAlmostEqual(reading["within_window_move_frac"], -0.15)
        self.assertFalse(reading["within_window_fires"])
        self.assertAlmostEqual(reading["hour_over_hour_move_frac"], -0.30)
        self.assertTrue(reading["hour_over_hour_fires"])
        self.assertTrue(reading["fires"])
        self.assertEqual(reading["reading"], "hour-over-hour")
        self.assertFalse(simulate.breaker_fires_within_window(-0.30))
        self.assertTrue(simulate.breaker_fires_hour_over_hour(-0.30))

    def test_exact_20_percent_does_not_fire(self):
        reading = oracle.breaker_reading(90000, 72000, 90000)
        self.assertAlmostEqual(reading["hour_over_hour_move_frac"], -0.20)
        self.assertFalse(reading["fires"])  # strict `>`

    def test_flat_market_silent(self):
        self.assertFalse(oracle.breaker_reading(90000, 90000, 90000)["fires"])

    def test_cmd_attest_breaker_reading_a_uses_window_start_price(self):
        # Premise check 2026-12-14: cmd_attest fed reading (a) the
        # OLDEST sample's price, which the breaker branch's own
        # condition places at least one full window before this
        # window's start -- so the logged within-window move was
        # measured against a price from two or more windows back.
        # Two hours: $70,000 -> $90,000, then $90,000 -> $45,000.
        # This hour's TWAP is $67,500; reading (a) against the
        # $90,000 window start is -25% and fires, while against
        # the oldest $70,000 sample it read -3.57% and stayed
        # silent. A pure-function test cannot catch the call site,
        # so this runs cmd_attest end to end on tmp state.
        import contextlib
        import io
        import tempfile
        import time
        import types
        import attest
        end = int(time.time()) // 60 * 60
        start = end - 3600
        rows = []
        for i in range(121):
            ts = start - 3600 + i * 60
            if i <= 60:
                price = 70000 + 20000 * i / 60
            else:
                price = 90000 - 45000 * (i - 60) / 60
            rows.append({"ts": ts, "median_usd": price,
                         "sources": ["coinbase", "kraken",
                                     "bitstamp"]})
        saved = (attest.SAMPLES_FILE, attest.KEY_FILE,
                 attest.RUNS_DIR)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                attest.SAMPLES_FILE = os.path.join(tmp, "samples.jsonl")
                attest.KEY_FILE = os.path.join(tmp, "oracle_key.json")
                attest.RUNS_DIR = os.path.join(tmp, "runs")
                with open(attest.SAMPLES_FILE, "w") as f:
                    for row in rows:
                        f.write(json.dumps(row) + "\n")
                fd = os.open(attest.KEY_FILE,
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as f:
                    json.dump({"secret_hex": SECRET_3.hex()}, f)
                args = types.SimpleNamespace(
                    vault_id="ab" * 32, p0_cents=9_000_000,
                    type="settlement")
                with contextlib.redirect_stdout(io.StringIO()):
                    attest.cmd_attest(args)
                names = os.listdir(attest.RUNS_DIR)
                self.assertEqual(len(names), 1)
                with open(os.path.join(attest.RUNS_DIR,
                                       names[0])) as f:
                    evidence = json.load(f)
        finally:
            (attest.SAMPLES_FILE, attest.KEY_FILE,
             attest.RUNS_DIR) = saved
        breaker = evidence["breaker"]
        self.assertAlmostEqual(evidence["twap_1h_usd"], 67500.0)
        self.assertAlmostEqual(
            breaker["within_window_move_frac"], -0.25)
        self.assertTrue(breaker["within_window_fires"])
        self.assertAlmostEqual(
            breaker["hour_over_hour_move_frac"], -0.15625)
        self.assertFalse(breaker["fires"])


SECRET_4 = bytes.fromhex("00" * 31 + "04")


class TestOutcomeAttestation(unittest.TestCase):
    """DLC outcome attestation (spec section 4.2, WP3/WP5 join).

    The pinned vector was generated by the Rust crate
    (`satd-vault::oracle::{announce, attest, outcome_message}` +
    `cet::cet_payout`) for the canonical terms (secrets 1/2 as
    user/HP, P0 $90,000, M $10,000, created_at 1700000000), oracle
    secret 3, nonce secret 4, CET step 120. The Python service must
    reproduce it byte for byte, or its attestations adapt no CET
    the Rust builder pre-signed.
    """

    VAULT_ID = bytes.fromhex(
        "f33bc5baf299d8a7325095fb4d95003126860d3c4f457f29ad9c29521f32b28c")
    P0 = 9_000_000

    def test_canonical_vault_id_matches_rust(self):
        vid = oracle.vault_id(
            bip340.compressed_pubkey(SECRET_1),
            bip340.compressed_pubkey(SECRET_2),
            self.P0, 1_000_000, 1_700_000_000)
        self.assertEqual(vid, self.VAULT_ID)

    def test_outcome_vector_matches_rust(self):
        announcement = oracle.announce_event(SECRET_3, self.VAULT_ID, SECRET_4)
        self.assertEqual(
            announcement["oracle_pubkey"],
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")
        self.assertEqual(
            announcement["nonce_point"],
            "e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13")
        self.assertEqual(
            oracle.outcome_message(self.VAULT_ID, 120).hex(),
            "e67ad8cad098c526342662870ade2a5622f757efbb5fa1d6bed6d8cbe2f62c8d")
        self.assertEqual(
            bip340.adaptor_point(
                bytes.fromhex(announcement["oracle_pubkey"]),
                bytes.fromhex(announcement["nonce_point"]),
                oracle.outcome_message(self.VAULT_ID, 120)).hex(),
            "022d30adbc6c3e88ee039755d35edc7011bc8a281c035ad1ca1d4e316f78ecaf10")
        outcome = oracle.attest_outcome(
            oracle_secret=SECRET_3, nonce_secret=SECRET_4,
            vault_id_bytes=self.VAULT_ID, price_cents=9_900_000,
            p0_cents=self.P0)
        self.assertEqual(outcome["cet_step"], 120)
        self.assertEqual(outcome["price_bps"], 11000)
        self.assertEqual(outcome["grid_price_usd_cents"], 9_900_000)
        self.assertEqual(
            outcome["signature"],
            "e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13"
            "3ce543d2159a4b3e8a7d1971b914fe0840c48c7f454096484f6d5ef9c8f405ec")
        self.assertEqual(
            oracle.verify_outcome_attestation(outcome, announcement, self.P0),
            [])

    def test_scalar_adapts_only_its_step(self):
        announcement = oracle.announce_event(SECRET_3, self.VAULT_ID, SECRET_4)
        outcome = oracle.attest_outcome(
            oracle_secret=SECRET_3, nonce_secret=SECRET_4,
            vault_id_bytes=self.VAULT_ID, price_cents=9_900_000,
            p0_cents=self.P0)
        s_point = bip340.scalar_point_compressed(
            bytes.fromhex(outcome["adaptation_secret"]))
        oracle_pub = bytes.fromhex(announcement["oracle_pubkey"])
        nonce = bytes.fromhex(announcement["nonce_point"])
        self.assertEqual(
            s_point,
            bip340.adaptor_point(
                oracle_pub, nonce, oracle.outcome_message(self.VAULT_ID, 120)))
        for other_step in (119, 121):
            self.assertNotEqual(
                s_point,
                bip340.adaptor_point(
                    oracle_pub, nonce,
                    oracle.outcome_message(self.VAULT_ID, other_step)))
        # The adaptation secret is not the oracle secret, and the raw
        # oracle secret adapts nothing (the pre-2026-12-13 scheme).
        self.assertNotEqual(
            bytes.fromhex(outcome["adaptation_secret"]), SECRET_3)
        self.assertNotEqual(
            bip340.scalar_point_compressed(SECRET_3), s_point)

    def test_nearest_step_grid_edges(self):
        self.assertEqual(oracle.nearest_cet_step(4_500_000, self.P0), 0)
        self.assertEqual(oracle.nearest_cet_step(18_000_000, self.P0), 300)
        self.assertEqual(oracle.nearest_cet_step(9_000_000, self.P0), 100)
        # One cent past either end price has no CET (Rust cet_for_price).
        self.assertIsNone(oracle.nearest_cet_step(4_499_999, self.P0))
        self.assertIsNone(oracle.nearest_cet_step(18_000_001, self.P0))
        with self.assertRaises(ValueError):
            oracle.attest_outcome(
                oracle_secret=SECRET_3, nonce_secret=SECRET_4,
                vault_id_bytes=self.VAULT_ID, price_cents=4_499_999,
                p0_cents=self.P0)

    def test_verify_rejects_tampering(self):
        announcement = oracle.announce_event(SECRET_3, self.VAULT_ID, SECRET_4)
        outcome = oracle.attest_outcome(
            oracle_secret=SECRET_3, nonce_secret=SECRET_4,
            vault_id_bytes=self.VAULT_ID, price_cents=9_900_000,
            p0_cents=self.P0)
        wrong_step = dict(outcome, cet_step=121)
        self.assertTrue(oracle.verify_outcome_attestation(
            wrong_step, announcement, self.P0))
        other_announcement = oracle.announce_event(
            SECRET_3, self.VAULT_ID, SECRET_1)
        self.assertTrue(oracle.verify_outcome_attestation(
            outcome, other_announcement, self.P0))
        other_vault = dict(outcome, vault_id=(bytes(32)).hex())
        self.assertTrue(oracle.verify_outcome_attestation(
            other_vault, announcement, self.P0))

    def test_nonce_equal_to_oracle_key_refused(self):
        # Premise check 2026-12-15: R == P was accepted by
        # announce/attest/verify (the Rust side already refused
        # it). The published scalar is then s = d'*(1+e), so
        # anyone recovers the oracle secret as s/(1+e). The
        # negated secret n-d has the same x-only key and must
        # refuse too.
        import tempfile

        import attest
        curve_order = int(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
            16)
        negated = (curve_order - 3).to_bytes(32, "big")
        for bad_nonce in (SECRET_3, negated):
            with self.assertRaises(ValueError):
                oracle.announce_event(SECRET_3, self.VAULT_ID, bad_nonce)
            with self.assertRaises(ValueError):
                oracle.attest_outcome(
                    oracle_secret=SECRET_3, nonce_secret=bad_nonce,
                    vault_id_bytes=self.VAULT_ID,
                    price_cents=9_900_000, p0_cents=self.P0)
        # Hand-built records bypassing announce: the independent
        # verifier must still refuse R == P.
        pub = bip340.pubkey_from_secret(SECRET_3)
        announcement = {
            "version": oracle.ATTESTATION_VERSION,
            "vault_id": self.VAULT_ID.hex(),
            "oracle_pubkey": pub.hex(),
            "nonce_point": pub.hex(),
        }
        message = oracle.outcome_message(self.VAULT_ID, 120)
        # Hand-built, because the signing primitive itself now
        # refuses R == P (see the next test): s = d'*(1+e) is
        # exactly the scalar such an attestation would publish.
        e = int.from_bytes(
            bip340._tagged_hash(
                "BIP0340/challenge", pub + pub + message),
            "big") % curve_order
        s = bip340._effective_secret(SECRET_3) * (1 + e) % curve_order
        sig = pub + s.to_bytes(32, "big")
        outcome = {
            "version": oracle.ATTESTATION_VERSION,
            "vault_id": self.VAULT_ID.hex(),
            "oracle_pubkey": pub.hex(),
            "nonce_point": pub.hex(),
            "attested_price_usd_cents": 9_900_000,
            "p0_usd_cents": self.P0,
            "cet_step": 120,
            "price_bps": 11000,
            "grid_price_usd_cents": 9_900_000,
            "outcome_message": message.hex(),
            "signature": sig.hex(),
            "adaptation_secret": sig[32:].hex(),
        }
        failures = oracle.verify_outcome_attestation(
            outcome, announcement, self.P0)
        self.assertTrue(
            any("nonce point equals the oracle key" in f
                for f in failures), failures)
        # A restored event state carrying the oracle secret as
        # the nonce secret refuses in the loader, before any
        # burn or release.
        state = {
            "announcement": announcement,
            "nonce_secret_hex": SECRET_3.hex(),
            "status": "announced",
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "event.json")
            with open(path, "w") as f:
                json.dump(state, f)
            os.chmod(path, 0o600)
            with self.assertRaises(SystemExit):
                attest._load_event(path, self.VAULT_ID.hex(), pub)

    def test_bip340_primitives_refuse_degenerate_inputs(self):
        # Premise check 2026-12-15: the oracle layer and the Rust
        # primitive refuse R == P, but the Python primitives
        # underneath still signed under it and derived an adaptor
        # point for it, so a direct caller bypassed every gate
        # above. A zero challenge published s = k (the nonce
        # secret) and collapsed the adaptor point to R, where the
        # Rust challenge refuses a zero scalar. And
        # compressed_pubkey aliased out-of-range secrets (n + 1
        # derived the key of 1) instead of validating like
        # pubkey_from_secret.
        curve_order = int(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
            16)
        negated = (curve_order - 3).to_bytes(32, "big")
        message = oracle.outcome_message(self.VAULT_ID, 120)
        pub = bip340.pubkey_from_secret(SECRET_3)
        for bad_nonce in (SECRET_3, negated):
            with self.assertRaises(ValueError):
                bip340.schnorr_sign_with_nonce(
                    SECRET_3, bad_nonce, message)
        with self.assertRaises(ValueError):
            bip340.adaptor_point(pub, pub, message)
        # Zero challenge, forced through the tagged hash.
        nonce_pub = bip340.pubkey_from_secret(SECRET_4)
        original = bip340._tagged_hash
        bip340._tagged_hash = lambda tag, msg: bytes(32)
        try:
            with self.assertRaises(RuntimeError):
                bip340.schnorr_sign_with_nonce(
                    SECRET_3, SECRET_4, message)
            with self.assertRaises(ValueError):
                bip340.adaptor_point(pub, nonce_pub, message)
        finally:
            bip340._tagged_hash = original
        for bad_secret in (bytes(32),
                           curve_order.to_bytes(32, "big"),
                           (curve_order + 1).to_bytes(32, "big"),
                           b"\x01", bytes(33)):
            with self.assertRaises(ValueError):
                bip340.compressed_pubkey(bad_secret)
        # Fresh inputs still work.
        self.assertEqual(
            len(bip340.schnorr_sign_with_nonce(
                SECRET_3, SECRET_4, message)), 64)
        self.assertEqual(
            len(bip340.adaptor_point(pub, nonce_pub, message)), 33)
        self.assertEqual(
            bip340.compressed_pubkey(SECRET_1)[1:],
            bip340.pubkey_from_secret(SECRET_1))

    def test_verify_outcome_never_raises_on_malformed_input(self):
        announcement = oracle.announce_event(SECRET_3, self.VAULT_ID,
                                             SECRET_4)
        outcome = oracle.attest_outcome(
            oracle_secret=SECRET_3, nonce_secret=SECRET_4,
            vault_id_bytes=self.VAULT_ID, price_cents=9_900_000,
            p0_cents=self.P0)
        for bad_outcome, bad_announcement in (
                (None, announcement), ([], announcement),
                (outcome, None), (outcome, []),
                (dict(outcome, note="unaudited"), announcement),
                (outcome, dict(announcement, note="unaudited")),
                (dict(outcome, p0_usd_cents=self.P0 + 1),
                 announcement)):
            self.assertTrue(oracle.verify_outcome_attestation(
                bad_outcome, bad_announcement, self.P0),
                (bad_outcome, bad_announcement))
        self.assertEqual(oracle.verify_outcome_attestation(
            outcome, announcement, self.P0), [])

    def test_cli_announce_attest_burn_cycle(self):
        # Full CLI cycle in a temp HOME: announce once, attest once.
        # A second announcement creates no new nonce (it re-prints
        # the recorded one), and a second outcome at a different
        # price under the same nonce is refused (nonce reuse leaks
        # the secret); re-running the same outcome re-releases the
        # identical recorded signature.
        import glob
        import subprocess
        import tempfile
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, HOME=tmp,
                       SATD_ORACLE_RUNS_DIR=os.path.join(tmp, "runs"))

            def run(*argv):
                return subprocess.run(
                    [sys.executable, os.path.join(here, "attest.py"), *argv],
                    capture_output=True, text=True, env=env)

            self.assertEqual(run("keygen").returncode, 0)
            vid = self.VAULT_ID.hex()
            first = run("announce", "--vault-id", vid)
            self.assertEqual(first.returncode, 0, first.stderr + first.stdout)
            announcement = json.loads(
                first.stdout.split("\nnonce secret")[0])
            # Re-announce: recovery only — the recorded
            # announcement, byte for byte, and no new nonce.
            again = run("announce", "--vault-id", vid)
            self.assertEqual(again.returncode, 0,
                             again.stderr + again.stdout)
            self.assertIn(announcement["nonce_point"], again.stdout)
            self.assertIn("no new nonce", again.stdout)
            attested = run("attest-outcome", "--vault-id", vid,
                           "--p0-cents", str(self.P0),
                           "--price-cents", "9900000")
            self.assertEqual(
                attested.returncode, 0, attested.stderr + attested.stdout)
            self.assertIn("CET step 120", attested.stdout)
            signature = [line for line in attested.stdout.splitlines()
                         if line.startswith("signature: ")][0]
            second = run("attest-outcome", "--vault-id", vid,
                         "--p0-cents", str(self.P0),
                         "--price-cents", "9000000")
            self.assertNotEqual(second.returncode, 0)
            self.assertIn("already attested", second.stdout + second.stderr)
            # Same outcome again: the identical recorded
            # signature is re-released, never a new one.
            released = run("attest-outcome", "--vault-id", vid,
                           "--p0-cents", str(self.P0),
                           "--price-cents", "9900000")
            self.assertEqual(released.returncode, 0,
                             released.stderr + released.stdout)
            self.assertIn(signature, released.stdout)
            self.assertIn("identical outcome re-released",
                          released.stdout)
            outcomes = glob.glob(os.path.join(tmp, "runs", "outcome-*.json"))
            self.assertEqual(len(outcomes), 2)
            verified = run(
                "verify-outcome", "--file", outcomes[0],
                "--announcement",
                os.path.join(tmp, "runs", f"announcement-{vid}.json"),
                "--p0-cents", str(self.P0))
            self.assertEqual(
                verified.returncode, 0, verified.stderr + verified.stdout)
            # The nonce secret never reaches the public evidence.
            with open(outcomes[0]) as f:
                evidence = f.read()
            self.assertNotIn("nonce_secret", evidence)

    def test_cli_concurrent_attest_outcome_signs_once(self):
        # Premise check 2026-12-14: the burn refused a second
        # outcome only sequentially — two attest-outcome
        # processes started together both loaded the announced
        # state, both signed at different prices (two signatures
        # under one nonce leak the oracle secret), and both
        # released (reproduced 30/30 concurrent pairs). Under
        # the per-event lock exactly one signs; the other waits,
        # sees the burn, and refuses. A concurrent pair at the
        # same price re-releases the identical signature. A
        # planted symlink at the lock path refuses untouched.
        import subprocess
        import tempfile
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, HOME=tmp,
                       SATD_ORACLE_RUNS_DIR=os.path.join(tmp, "runs"))

            def run(*argv):
                return subprocess.run(
                    [sys.executable, os.path.join(here, "attest.py"),
                     *argv],
                    capture_output=True, text=True, env=env)

            def concurrent(vid, prices):
                procs = [subprocess.Popen(
                    [sys.executable, os.path.join(here, "attest.py"),
                     "attest-outcome", "--vault-id", vid,
                     "--p0-cents", str(self.P0),
                     "--price-cents", price],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, env=env) for price in prices]
                results = []
                for proc in procs:
                    out, err = proc.communicate()
                    results.append((proc.returncode, out, err))
                return results

            def signatures(results):
                return [[line for line in out.splitlines()
                         if line.startswith("signature: ")]
                        for _code, out, _err in results]

            self.assertEqual(run("keygen").returncode, 0)
            vid = self.VAULT_ID.hex()
            self.assertEqual(
                run("announce", "--vault-id", vid).returncode, 0)
            results = concurrent(vid, ("9900000", "8100000"))
            self.assertEqual(
                sorted(code for code, _o, _e in results), [0, 1],
                results)
            refused = [out + err for code, out, err in results
                       if code != 0][0]
            self.assertIn("already attested", refused)
            # Exactly one signature was ever released.
            released = [sig for sig in signatures(results) if sig]
            self.assertEqual(len(released), 1, results)

            # Same price concurrently: one signs, the other
            # re-releases the identical recorded signature.
            vid2 = (bytes(31) + b"\x02").hex()
            self.assertEqual(
                run("announce", "--vault-id", vid2).returncode, 0)
            results = concurrent(vid2, ("9900000", "9900000"))
            self.assertEqual(
                [code for code, _o, _e in results], [0, 0], results)
            sigs = signatures(results)
            self.assertEqual(sigs[0], sigs[1])
            self.assertEqual(len(sigs[0]), 1)

            # A planted symlink at the lock path refuses before
            # signing and leaves the event announced.
            vid3 = (bytes(31) + b"\x03").hex()
            self.assertEqual(
                run("announce", "--vault-id", vid3).returncode, 0)
            events = os.path.join(tmp, ".config", "satd-oracle",
                                  "events")
            lock = os.path.join(events, f"{vid3}.lock")
            target = os.path.join(tmp, "lock-target")
            with open(target, "w") as f:
                f.write("untouched")
            os.unlink(lock)
            os.symlink(target, lock)
            refused = run("attest-outcome", "--vault-id", vid3,
                          "--p0-cents", str(self.P0),
                          "--price-cents", "9900000")
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("event lock",
                          refused.stdout + refused.stderr)
            with open(target) as f:
                self.assertEqual(f.read(), "untouched")
            os.unlink(lock)
            attested = run("attest-outcome", "--vault-id", vid3,
                           "--p0-cents", str(self.P0),
                           "--price-cents", "9900000")
            self.assertEqual(attested.returncode, 0,
                             attested.stderr + attested.stdout)

    def test_cli_oracle_recovery_after_lost_evidence(self):
        # Premise check 2026-12-14: the burn record stored only
        # step + price and the signature lived solely in the
        # runs/ evidence written after the burn — an evidence
        # write failure crashed with a traceback after the burn,
        # the signature was never printed, and every retry
        # refused as already attested, stranding the vault on
        # its refund. A lost announcement file likewise had no
        # recovery (re-announce refused). Now the burn records
        # the released signature (public) and re-verifies it on
        # load; announce/attest-outcome re-release the recorded
        # public objects identically, never a new nonce or a
        # second outcome, and a tampered recorded signature or
        # a legacy burn record refuses.
        import glob
        import shutil
        import subprocess
        import tempfile
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmp:
            runs = os.path.join(tmp, "runs")
            env = dict(os.environ, HOME=tmp,
                       SATD_ORACLE_RUNS_DIR=runs)

            def run(*argv):
                return subprocess.run(
                    [sys.executable, os.path.join(here, "attest.py"), *argv],
                    capture_output=True, text=True, env=env)

            def attest(price="9900000", p0=None):
                return run("attest-outcome", "--vault-id", vid,
                           "--p0-cents", str(p0 or self.P0),
                           "--price-cents", price)

            self.assertEqual(run("keygen").returncode, 0)
            vid = self.VAULT_ID.hex()
            first = run("announce", "--vault-id", vid)
            self.assertEqual(first.returncode, 0,
                             first.stderr + first.stdout)
            announcement = json.loads(
                first.stdout.split("\nnonce secret")[0])
            # Lost announcement file: re-announce recovers the
            # recorded announcement, same R, file rewritten.
            announcement_file = os.path.join(
                runs, f"announcement-{vid}.json")
            os.unlink(announcement_file)
            recovered = run("announce", "--vault-id", vid)
            self.assertEqual(recovered.returncode, 0,
                             recovered.stderr + recovered.stdout)
            self.assertIn(announcement["nonce_point"], recovered.stdout)
            with open(announcement_file) as f:
                self.assertEqual(json.load(f), announcement)
            # Evidence directory broken after the burn: the
            # signature is still released, no traceback.
            shutil.rmtree(runs)
            with open(runs, "w"):
                pass
            attested = attest()
            self.assertEqual(attested.returncode, 0,
                             attested.stderr + attested.stdout)
            self.assertNotIn("Traceback", attested.stderr)
            signature = [line for line in attested.stdout.splitlines()
                         if line.startswith("signature: ")][0]
            self.assertIn("evidence file NOT written", attested.stdout)
            # Runs restored: identical re-release + evidence.
            os.unlink(runs)
            released = attest()
            self.assertEqual(released.returncode, 0,
                             released.stderr + released.stdout)
            self.assertIn(signature, released.stdout)
            outcomes = glob.glob(os.path.join(runs, "outcome-*.json"))
            self.assertEqual(len(outcomes), 1)
            # The announcement file went with the broken runs/;
            # re-announce rewrites it (same R), then the
            # re-released outcome verifies against it.
            self.assertEqual(
                run("announce", "--vault-id", vid).returncode, 0)
            verified = run(
                "verify-outcome", "--file", outcomes[0],
                "--announcement", announcement_file,
                "--p0-cents", str(self.P0))
            self.assertEqual(verified.returncode, 0,
                             verified.stderr + verified.stdout)
            # A different price or P0 is a second outcome: refused.
            self.assertNotEqual(attest(price="9000000").returncode, 0)
            self.assertNotEqual(attest(p0=self.P0 + 100).returncode, 0)
            # Tampered recorded signature refuses in the loader.
            event_file = os.path.join(
                tmp, ".config", "satd-oracle", "events", vid + ".json")
            with open(event_file) as f:
                burned = json.load(f)
            tampered = dict(burned, attested_signature="00" * 64)
            with open(event_file, "w") as f:
                json.dump(tampered, f)
            refused = attest()
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("recorded outcome does not verify",
                          refused.stdout + refused.stderr)
            self.assertNotIn(signature, refused.stdout)
            # Legacy burn record (no recorded signature): still
            # burned, nothing to re-release, never signs again.
            legacy = {k: v for k, v in burned.items()
                      if k not in ("attested_signature",
                                   "attested_p0_usd_cents")}
            with open(event_file, "w") as f:
                json.dump(legacy, f)
            refused = attest()
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("predates recorded signatures",
                          refused.stdout + refused.stderr)

    def test_cli_event_state_cannot_be_unburned_or_forged(self):
        # Premise check 2026-12-13: the event state was loaded
        # with a plain json.load and only `status` was read, so
        # a hand-edited burned state carrying
        # `"status": "attested"` first and `"status": "announced"`
        # second loaded last-wins as announced — the burn was
        # undone and a second outcome attested under the same
        # nonce (reproduced end to end; two signatures under one
        # nonce leak the oracle secret). The loader now refuses
        # anything but exactly the writer's state, bound to this
        # vault, the loaded oracle key, and a nonce secret that
        # derives the announced point; announce creates the
        # state exclusively and never overwrites an existing
        # (even malformed or dangling-symlink) event file.
        import glob
        import stat
        import subprocess
        import tempfile
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, HOME=tmp,
                       SATD_ORACLE_RUNS_DIR=os.path.join(tmp, "runs"))

            def run(*argv):
                return subprocess.run(
                    [sys.executable, os.path.join(here, "attest.py"), *argv],
                    capture_output=True, text=True, env=env)

            def attest():
                return run("attest-outcome", "--vault-id", vid,
                           "--p0-cents", str(self.P0),
                           "--price-cents", "9900000")

            self.assertEqual(run("keygen").returncode, 0)
            vid = self.VAULT_ID.hex()
            events = os.path.join(
                tmp, ".config", "satd-oracle", "events")
            event_file = os.path.join(events, vid + ".json")
            # A dangling symlink is an existing event name:
            # announce refuses and leaves it untouched.
            os.makedirs(events)
            # Operator posture for a pre-existing events
            # directory (2026-12-16): a group/other-writable
            # non-sticky store directory now refuses instead
            # of being silently chmodded, so create it 0700
            # (makedirs' default mode is umask/ACL-filtered
            # and can be group-writable).
            os.chmod(events, 0o700)
            os.symlink(os.path.join(tmp, "nowhere"), event_file)
            refused = run("announce", "--vault-id", vid)
            self.assertNotEqual(refused.returncode, 0)
            self.assertTrue(os.path.islink(event_file))
            os.unlink(event_file)
            self.assertEqual(
                run("announce", "--vault-id", vid).returncode, 0)
            self.assertEqual(
                stat.S_IMODE(os.stat(event_file).st_mode), 0o600)
            with open(event_file) as f:
                announced_raw = f.read()
            announced = json.loads(announced_raw)
            other_vault = dict(
                announced,
                announcement=dict(announced["announcement"],
                                  vault_id=(bytes(32)).hex()))
            wrong_nonce = dict(
                announced, nonce_secret_hex=SECRET_4.hex())
            forged = (
                # Duplicate status: the un-burn spelling.
                '{"status": "attested", "status": "announced", '
                '"announcement": %s, "nonce_secret_hex": "%s"}'
                % (json.dumps(announced["announcement"]),
                   announced["nonce_secret_hex"]),
                json.dumps(dict(announced, note="unaudited")),
                json.dumps(dict(announced, status="pending")),
                json.dumps(other_vault),
                json.dumps(wrong_nonce),
                json.dumps(dict(announced,
                                nonce_secret_hex="00" * 32)),
                "not json",
                "[]",
            )
            for raw in forged:
                with open(event_file, "w") as f:
                    f.write(raw)
                refused = attest()
                self.assertNotEqual(refused.returncode, 0, raw)
                self.assertIn("REFUSE TO ATTEST",
                              refused.stdout + refused.stderr)
                self.assertNotIn("Traceback",
                                 refused.stdout + refused.stderr)
                self.assertNotIn(announced["nonce_secret_hex"],
                                 refused.stdout + refused.stderr)
            self.assertEqual(
                glob.glob(os.path.join(tmp, "runs", "outcome-*.json")),
                [])
            # The genuine announced state still attests, once.
            with open(event_file, "w") as f:
                f.write(announced_raw)
            self.assertEqual(attest().returncode, 0)
            with open(event_file) as f:
                burned = json.load(f)
            self.assertEqual(burned["status"], "attested")
            # The reproduced un-burn now refuses, and so does a
            # burned state missing its burn fields.
            unburn = (
                '{"status": "attested", "status": "announced", '
                '"announcement": %s, "nonce_secret_hex": "%s"}'
                % (json.dumps(burned["announcement"]),
                   burned["nonce_secret_hex"]))
            for raw in (unburn, json.dumps(
                    {k: v for k, v in burned.items()
                     if k != "attested_cet_step"})):
                with open(event_file, "w") as f:
                    f.write(raw)
                refused = attest()
                self.assertNotEqual(refused.returncode, 0, raw)
                self.assertIn("REFUSE TO ATTEST",
                              refused.stdout + refused.stderr)
            self.assertEqual(
                len(glob.glob(os.path.join(tmp, "runs",
                                           "outcome-*.json"))), 1)

    def test_cli_keygen_refuses_to_overwrite_oracle_key(self):
        # Premise check 2026-12-13: keygen ran twice and silently
        # replaced the oracle key, orphaning vaults that pinned
        # the old key and announcements made under it. The second
        # run must refuse and leave the key file byte-identical;
        # a malformed key file is refused by the loader (never a
        # traceback, never coerced) and keygen still will not
        # destroy it.
        import stat
        import subprocess
        import tempfile
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, HOME=tmp,
                       SATD_ORACLE_RUNS_DIR=os.path.join(tmp, "runs"))

            def run(*argv):
                return subprocess.run(
                    [sys.executable, os.path.join(here, "attest.py"), *argv],
                    capture_output=True, text=True, env=env)

            self.assertEqual(run("keygen").returncode, 0)
            key_file = os.path.join(
                tmp, ".config", "satd-oracle", "oracle_key.json")
            with open(key_file, "rb") as f:
                original = f.read()
            self.assertEqual(
                stat.S_IMODE(os.stat(key_file).st_mode), 0o600)
            second = run("keygen")
            self.assertNotEqual(second.returncode, 0)
            self.assertIn("REFUSE TO GENERATE",
                          second.stdout + second.stderr)
            with open(key_file, "rb") as f:
                self.assertEqual(f.read(), original)
            vid = self.VAULT_ID.hex()
            for malformed in (
                    '{"secret_hex": "%s", "secret_hex": "%s"}'
                    % ("00" * 31 + "03", "00" * 31 + "04"),
                    '{"secret_hex": "%s", "note": "unaudited"}'
                    % ("00" * 31 + "03"),
                    '{"secret_hex": "abcd"}',
                    '{"secret_hex": "%s"}' % ("00" * 32),
                    "not json"):
                with open(key_file, "w") as f:
                    f.write(malformed)
                refused = run("announce", "--vault-id", vid)
                self.assertNotEqual(refused.returncode, 0, malformed)
                self.assertIn("REFUSE TO SIGN",
                              refused.stdout + refused.stderr)
                self.assertNotIn("Traceback",
                                 refused.stdout + refused.stderr)
                # Even a malformed key file is never overwritten.
                self.assertNotEqual(run("keygen").returncode, 0)
                with open(key_file) as f:
                    self.assertEqual(f.read(), malformed)


class TestSamplesWriteGate(unittest.TestCase):
    def test_sample_and_bootstrap_never_write_through_symlink(self):
        # Premise check 2026-12-14: `sample` appended and
        # `bootstrap` rewrote samples.jsonl with plain open(), so
        # a symlink planted there was followed -- bootstrap
        # truncated the link's target and sample appended a JSON
        # row into it (both reproduced). Sample must refuse the
        # link, leaving the target byte-identical; and a
        # non-finite bootstrap row must refuse with the old
        # samples intact. Since the aliasing-resistance round
        # (2026-12-16) bootstrap refuses the link too, instead
        # of replacing the link itself: a symlinked samples name
        # carries a different lock, so replacing it would fork
        # the evidence -- the operator removes the alias by
        # hand, then bootstrap writes the real file.
        import tempfile
        import types

        import attest
        with tempfile.TemporaryDirectory() as tmp:
            victim = os.path.join(tmp, "victim.txt")
            samples = os.path.join(tmp, "samples.jsonl")
            with open(victim, "w") as f:
                f.write("IMPORTANT\n")
            os.symlink(victim, samples)
            original_file = attest.SAMPLES_FILE
            original_spot = oracle.fetch_spot_all
            original_candles = oracle.fetch_minute_medians
            original_window = oracle.latest_full_window
            attest.SAMPLES_FILE = samples
            try:
                oracle.fetch_spot_all = lambda: (
                    {"coinbase": 90000.0, "kraken": 90010.0,
                     "bitstamp": 89990.0}, {})
                with self.assertRaises(SystemExit):
                    attest.cmd_sample(None)
                with open(victim) as f:
                    self.assertEqual(f.read(), "IMPORTANT\n")

                import time as _time
                base = int(_time.time()) - 120
                window = [(base + i, 90000.0) for i in range(61)]
                evidence = [{
                    "ts": ts,
                    "sources": ["coinbase", "kraken", "bitstamp"],
                    "discarded": [], "fallback": False,
                } for ts, _price in window]
                oracle.fetch_minute_medians = \
                    lambda minutes: (window, evidence)
                oracle.latest_full_window = \
                    lambda s: (s[0][0], s[-1][0], s)
                with self.assertRaises(SystemExit):
                    attest.cmd_bootstrap(
                        types.SimpleNamespace(minutes=60))
                with open(victim) as f:
                    self.assertEqual(f.read(), "IMPORTANT\n")
                self.assertTrue(os.path.islink(samples))
                # Alias removed by hand: bootstrap writes the
                # real samples file.
                os.unlink(samples)
                attest.cmd_bootstrap(types.SimpleNamespace(minutes=60))
                with open(victim) as f:
                    self.assertEqual(f.read(), "IMPORTANT\n")
                self.assertFalse(os.path.islink(samples))
                with open(samples) as f:
                    rows = [json.loads(line) for line in f]
                self.assertEqual(len(rows), 61)
                self.assertEqual(rows[0]["sources"],
                                 ["coinbase", "kraken", "bitstamp"])

                # Normal append still works on the real file.
                attest.cmd_sample(None)
                with open(samples) as f:
                    self.assertEqual(len(f.readlines()), 62)

                # A non-finite price refuses before touching disk.
                with open(samples, "rb") as f:
                    before = f.read()
                bad = [(base + i, float("nan")) for i in range(61)]
                oracle.fetch_minute_medians = \
                    lambda minutes: (bad, evidence)
                with self.assertRaises(ValueError):
                    attest.cmd_bootstrap(
                        types.SimpleNamespace(minutes=60))
                with open(samples, "rb") as f:
                    self.assertEqual(f.read(), before)
            finally:
                attest.SAMPLES_FILE = original_file
                oracle.fetch_spot_all = original_spot
                oracle.fetch_minute_medians = original_candles
                oracle.latest_full_window = original_window


class TestSampleWriterFreshnessGate(unittest.TestCase):
    def test_writers_never_poison_or_destroy_samples(self):
        # Premise check 2026-12-14: bootstrap replaced good live
        # samples with a complete but day-old candle window no
        # attestation could sign, and two `sample` runs in one
        # second appended a duplicate ts the loader then refused
        # forever. Both writers now refuse, file intact.
        import tempfile
        import time as _time
        import types

        import attest
        with tempfile.TemporaryDirectory() as tmp:
            samples = os.path.join(tmp, "samples.jsonl")
            now = int(_time.time())
            end = (now // 60) * 60 - 60
            good = "".join(json.dumps({
                "ts": end - 3600 + i * 60, "median_usd": 90000.0,
                "sources": {"coinbase": 90000.0, "kraken": 90000.0,
                            "bitstamp": 90000.0},
                "discarded": [], "fallback": False}) + "\n"
                for i in range(61))
            with open(samples, "w") as f:
                f.write(good)
            original_file = attest.SAMPLES_FILE
            original_spot = oracle.fetch_spot_all
            original_candles = oracle.fetch_minute_medians
            attest.SAMPLES_FILE = samples
            try:
                for stale_end in (end - 86400, end + 86400):
                    stale = [(stale_end - 3600 + i * 60, 50000.0)
                             for i in range(61)]
                    evidence = [{
                        "ts": ts,
                        "sources": ["coinbase", "kraken", "bitstamp"],
                        "discarded": [], "fallback": False,
                    } for ts, _price in stale]
                    oracle.fetch_minute_medians = \
                        lambda minutes, s=stale, e=evidence: (s, e)
                    with self.assertRaises(SystemExit):
                        attest.cmd_bootstrap(
                            types.SimpleNamespace(minutes=60))
                    with open(samples) as f:
                        self.assertEqual(f.read(), good)

                oracle.fetch_spot_all = lambda: (
                    {"coinbase": 90000.0, "kraken": 90010.0,
                     "bitstamp": 89990.0}, {})
                attest.cmd_sample(None)
                with open(samples, "rb") as f:
                    before = f.read()
                # Same-second second run: refused, not appended.
                with self.assertRaises(SystemExit):
                    attest.cmd_sample(None)
                with open(samples, "rb") as f:
                    self.assertEqual(f.read(), before)
                # And the file the writer left still loads.
                self.assertEqual(
                    len(attest._load_samples_with_sources()), 62)
            finally:
                attest.SAMPLES_FILE = original_file
                oracle.fetch_spot_all = original_spot
                oracle.fetch_minute_medians = original_candles


def _concurrent_sample_child(samples, barrier, results):
    import attest
    attest.SAMPLES_FILE = samples

    def fetch():
        # Both processes have fetched before either may write:
        # the interleaving that used to poison the file.
        barrier.wait(timeout=30)
        return ({"coinbase": 90000.0, "kraken": 90010.0,
                 "bitstamp": 89990.0}, {})

    oracle.fetch_spot_all = fetch
    try:
        attest.cmd_sample(None)
        results.put("appended")
    except SystemExit as exc:
        results.put(f"refused: {exc}")


class TestSampleWriterLockGate(unittest.TestCase):
    def test_concurrent_samples_never_poison_the_file(self):
        # Premise check 2026-12-14: the duplicate-ts gate was
        # sequential only -- two `sample` processes started
        # together both loaded the same last row, both passed,
        # and both appended at the same ts, after which the
        # loader refused the file forever (reproduced). Writers
        # now hold the samples flock across check-and-append, so
        # the second run waits, sees the first row, and refuses
        # (or, across a second boundary, appends a later ts);
        # either way the file still loads with unique timestamps.
        import multiprocessing
        import tempfile
        import time as _time

        import attest
        if attest.fcntl is None:
            self.skipTest("samples lock needs fcntl")
        with tempfile.TemporaryDirectory() as tmp:
            samples = os.path.join(tmp, "samples.jsonl")
            end = (int(_time.time()) // 60) * 60 - 60
            with open(samples, "w") as f:
                for i in range(61):
                    f.write(json.dumps({
                        "ts": end - 3600 + i * 60,
                        "median_usd": 90000.0,
                        "sources": {"coinbase": 90000.0,
                                    "kraken": 90000.0,
                                    "bitstamp": 90000.0},
                        "discarded": [], "fallback": False}) + "\n")
            ctx = multiprocessing.get_context("fork")
            barrier = ctx.Barrier(2)
            results = ctx.Queue()
            procs = [ctx.Process(
                target=_concurrent_sample_child,
                args=(samples, barrier, results))
                for _ in range(2)]
            for proc in procs:
                proc.start()
            for proc in procs:
                proc.join(60)
                self.assertFalse(proc.is_alive())
            outcomes = sorted(results.get(timeout=10)
                              for _ in procs)
            self.assertIn("appended", outcomes)
            original_file = attest.SAMPLES_FILE
            attest.SAMPLES_FILE = samples
            try:
                rows = attest._load_samples_with_sources()
            finally:
                attest.SAMPLES_FILE = original_file
            timestamps = [ts for ts, _price, _present in rows]
            self.assertEqual(timestamps, sorted(set(timestamps)))
            self.assertIn(len(rows), (62, 63))


class TestOracleBoundaryGate(unittest.TestCase):
    def test_oracle_inputs_refuse_cleanly_never_traceback(self):
        # Premise check 2026-12-14: every oracle loader used
        # plain json.load on the open file, so a deeply nested
        # attestation crashed `verify` with RecursionError, a
        # huge file was read whole before any check, invalid
        # UTF-8 / deep rows in samples.jsonl tracebacked, and
        # the secret files (oracle key, event nonce state)
        # loaded through symlinks and world-readable — a
        # symlinked key silently swapped the pinned oracle
        # identity (all reproduced). Reads are now bounded,
        # deep nesting and bad UTF-8 refuse with the file/line
        # named, and secret files refuse symlinks and
        # group/other permission bits.
        import subprocess
        import tempfile

        import attest
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, HOME=tmp,
                       SATD_ORACLE_RUNS_DIR=os.path.join(tmp, "runs"))

            def run(*argv):
                return subprocess.run(
                    [sys.executable, os.path.join(here, "attest.py"),
                     *argv], capture_output=True, text=True, env=env)

            # Deep nesting and oversize evidence: INVALID, no
            # traceback, on the public verify path.
            for name, raw in (
                    ("deep.json", "[" * 20000 + "]" * 20000),
                    ("huge.json",
                     '{"x": "' + "A" * 1_100_000 + '"}')):
                path = os.path.join(tmp, name)
                with open(path, "w") as f:
                    f.write(raw)
                refused = run("verify", "--file", path,
                              "--oracle-pubkey", "02" + "11" * 32,
                              "--p0-cents", "9000000")
                self.assertNotEqual(refused.returncode, 0, name)
                self.assertIn("INVALID",
                              refused.stdout + refused.stderr)
                self.assertNotIn("Traceback",
                                 refused.stdout + refused.stderr)

            # The oracle key: world-readable refuses, a symlink
            # refuses even to a 0600 target, the honest 0600
            # regular file still announces.
            self.assertEqual(run("keygen").returncode, 0)
            key_file = os.path.join(
                tmp, ".config", "satd-oracle", "oracle_key.json")
            vid = "ab" * 32
            os.chmod(key_file, 0o644)
            refused = run("announce", "--vault-id", vid)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("chmod 600",
                          refused.stdout + refused.stderr)
            self.assertNotIn("Traceback",
                             refused.stdout + refused.stderr)
            os.chmod(key_file, 0o600)
            moved = os.path.join(tmp, "moved_key.json")
            os.rename(key_file, moved)
            os.symlink(moved, key_file)
            refused = run("announce", "--vault-id", vid)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("symlink", refused.stdout + refused.stderr)
            os.unlink(key_file)
            os.rename(moved, key_file)
            self.assertEqual(
                run("announce", "--vault-id", vid).returncode, 0)

            # The event nonce state: loosening its mode refuses
            # attestation; restoring 0600 attests exactly once.
            event_file = os.path.join(
                tmp, ".config", "satd-oracle", "events",
                vid + ".json")
            os.chmod(event_file, 0o640)
            refused = run("attest-outcome", "--vault-id", vid,
                          "--p0-cents", "9000000",
                          "--price-cents", "9900000")
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("REFUSE TO ATTEST",
                          refused.stdout + refused.stderr)
            self.assertNotIn("Traceback",
                             refused.stdout + refused.stderr)
            os.chmod(event_file, 0o600)
            self.assertEqual(run(
                "attest-outcome", "--vault-id", vid,
                "--p0-cents", "9000000",
                "--price-cents", "9900000").returncode, 0)

            # Samples: bad UTF-8, deep nesting and an oversize
            # row refuse with the line named, never traceback.
            samples = os.path.join(tmp, "samples.jsonl")
            original_file = attest.SAMPLES_FILE
            attest.SAMPLES_FILE = samples
            try:
                for raw in (b"\xff\xfe\n",
                            ("[" * 20000 + "]" * 20000 + "\n")
                            .encode(),
                            b'{"ts": 1, "median_usd": 90000, "x": "'
                            + b"A" * 70_000 + b'"}\n'):
                    with open(samples, "wb") as f:
                        f.write(raw)
                    with self.assertRaises(SystemExit) as ctx:
                        attest._load_samples_with_sources()
                    self.assertIn("REFUSE TO SIGN", str(ctx.exception))
                    self.assertIn("line 1", str(ctx.exception))
            finally:
                attest.SAMPLES_FILE = original_file


class TestStoreAliasingResistance(unittest.TestCase):
    """Filesystem aliasing/replacement resistance for the oracle
    durable stores (2026-12-16): oracle key, per-vault event
    state + per-event lock, samples.jsonl + its lock, at parity
    with the frost/engine/CLI durable stores. Real filesystem
    operations in a temp tree (hard links, symlinks, fifos,
    directory modes, chown to another uid -- skipping where
    chown is not permitted rather than faking the filesystem):
    every refusal is the component's REFUSE SystemExit, creates
    nothing (in particular no lock for a refused alias), and
    leaves the store byte-identical; removing the alias or
    restoring the posture makes the honest flow work again.
    """

    def setUp(self):
        import contextlib
        import io
        import tempfile
        import types

        import attest
        self.attest = attest
        self.types = types
        self._contextlib = contextlib
        self._io = io
        self.tmp_obj = tempfile.TemporaryDirectory()
        self.tmp = self.tmp_obj.name
        self.config = os.path.join(self.tmp, "satd-oracle")
        self.saved = (attest.KEY_FILE, attest.EVENTS_DIR,
                      attest.SAMPLES_FILE, attest.RUNS_DIR)
        attest.KEY_FILE = os.path.join(self.config,
                                       "oracle_key.json")
        attest.EVENTS_DIR = os.path.join(self.config, "events")
        attest.SAMPLES_FILE = os.path.join(self.tmp,
                                           "samples.jsonl")
        attest.RUNS_DIR = os.path.join(self.tmp, "runs")
        self.quiet(attest.cmd_keygen, None)

    def tearDown(self):
        (self.attest.KEY_FILE, self.attest.EVENTS_DIR,
         self.attest.SAMPLES_FILE,
         self.attest.RUNS_DIR) = self.saved
        self.tmp_obj.cleanup()

    def quiet(self, fn, *args):
        out = self._io.StringIO()
        with self._contextlib.redirect_stdout(out):
            fn(*args)
        return out.getvalue()

    def refuses(self, fn, *args, needle=None):
        out = self._io.StringIO()
        with self._contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                fn(*args)
        message = str(ctx.exception)
        self.assertIn("REFUSE", message)
        if needle is not None:
            self.assertIn(needle, message)
        return message, out.getvalue()

    def vid(self, n):
        return f"{n:064x}"

    def event_path(self, n):
        return os.path.join(self.attest.EVENTS_DIR,
                            self.vid(n) + ".json")

    def lock_path(self, n):
        return os.path.join(self.attest.EVENTS_DIR,
                            self.vid(n) + ".lock")

    def announce(self, n):
        return self.quiet(
            self.attest.cmd_announce,
            self.types.SimpleNamespace(vault_id=self.vid(n)))

    def attest_outcome(self, n, price=9_900_000):
        return self.quiet(
            self.attest.cmd_attest_outcome,
            self.types.SimpleNamespace(
                vault_id=self.vid(n), p0_cents=9_000_000,
                price_cents=price))

    def attest_outcome_refuses(self, n, needle=None):
        return self.refuses(
            self.attest.cmd_attest_outcome,
            self.types.SimpleNamespace(
                vault_id=self.vid(n), p0_cents=9_000_000,
                price_cents=9_900_000),
            needle=needle)

    def read_bytes(self, path):
        with open(path, "rb") as f:
            return f.read()

    def chown_to_other(self, path):
        other_uid = 65534 if os.geteuid() == 0 else 0
        try:
            os.chown(path, other_uid, -1)
        except OSError as exc:
            self.skipTest(
                f"cannot chown to another uid here: {exc}")
        return other_uid

    def write_samples(self, path=None):
        import time as _time
        path = path or self.attest.SAMPLES_FILE
        end = int(_time.time()) - 7200
        rows = "".join(json.dumps({
            "ts": end + i * 60, "median_usd": 90000.0,
            "sources": {"coinbase": 90000.0, "kraken": 90000.0,
                        "bitstamp": 90000.0},
            "discarded": [], "fallback": False}) + "\n"
            for i in range(61))
        with open(path, "w") as f:
            f.write(rows)
        return rows.encode()

    def mock_spot(self):
        original = oracle.fetch_spot_all
        oracle.fetch_spot_all = lambda: (
            {"coinbase": 90000.0, "kraken": 90010.0,
             "bitstamp": 89990.0}, {})
        self.addCleanup(
            setattr, oracle, "fetch_spot_all", original)

    def test_hard_linked_event_state_refused_before_lock(self):
        # A hard-linked announced state keeps an un-burned copy
        # of the nonce record alive past the burn's atomic
        # replace, and an alias name carries a different lock:
        # refuse before the lock file is even created.
        self.announce(1)
        before = self.read_bytes(self.event_path(1))
        os.unlink(self.lock_path(1))
        alias = os.path.join(self.attest.EVENTS_DIR, "alias.json")
        os.link(self.event_path(1), alias)
        _msg, out = self.attest_outcome_refuses(1, "hard links")
        self.assertNotIn("signature:", out)
        self.assertFalse(os.path.exists(self.lock_path(1)))
        self.assertEqual(self.read_bytes(self.event_path(1)),
                         before)
        # Announce recovery refuses the alias too.
        self.refuses(
            self.attest.cmd_announce,
            self.types.SimpleNamespace(vault_id=self.vid(1)),
            needle="hard links")
        os.unlink(alias)
        self.assertIn("signature:", self.attest_outcome(1))

    def test_hard_linked_event_lock_refused(self):
        self.announce(2)
        before = self.read_bytes(self.event_path(2))
        alias = os.path.join(self.attest.EVENTS_DIR, "lock-alias")
        os.link(self.lock_path(2), alias)
        self.attest_outcome_refuses(2, "hard links")
        self.assertEqual(self.read_bytes(self.event_path(2)),
                         before)
        os.unlink(alias)
        self.assertIn("signature:", self.attest_outcome(2))

    def test_symlink_and_nonregular_event_state_refused(self):
        self.announce(3)
        saved = os.path.join(self.tmp, "saved-event.json")
        os.rename(self.event_path(3), saved)
        before = self.read_bytes(saved)
        os.unlink(self.lock_path(3))
        # Symlink to the real state, dangling symlink, fifo,
        # and directory at the event path all refuse before
        # the lock is created; the real state is untouched.
        os.symlink(saved, self.event_path(3))
        self.attest_outcome_refuses(3, "symlink")
        self.assertFalse(os.path.exists(self.lock_path(3)))
        os.unlink(self.event_path(3))
        os.symlink(os.path.join(self.tmp, "nowhere"),
                   self.event_path(3))
        self.attest_outcome_refuses(3, "symlink")
        self.assertFalse(os.path.exists(self.lock_path(3)))
        os.unlink(self.event_path(3))
        os.mkfifo(self.event_path(3))
        self.attest_outcome_refuses(3, "not a regular file")
        self.assertFalse(os.path.exists(self.lock_path(3)))
        os.unlink(self.event_path(3))
        os.mkdir(self.event_path(3))
        self.attest_outcome_refuses(3, "not a regular file")
        self.assertFalse(os.path.exists(self.lock_path(3)))
        os.rmdir(self.event_path(3))
        self.assertEqual(self.read_bytes(saved), before)
        os.rename(saved, self.event_path(3))
        self.assertIn("signature:", self.attest_outcome(3))

    def test_writable_parent_ancestor_refused_sticky_allowed(self):
        self.announce(4)
        before = self.read_bytes(self.event_path(4))
        # Group/other-writable non-sticky events directory.
        os.chmod(self.attest.EVENTS_DIR, 0o777)
        try:
            self.attest_outcome_refuses(4, "sticky")
        finally:
            os.chmod(self.attest.EVENTS_DIR, 0o700)
        # Group/other-writable non-sticky ancestor.
        os.chmod(self.config, 0o777)
        try:
            self.attest_outcome_refuses(4, "ancestor")
        finally:
            os.chmod(self.config, 0o700)
        self.assertEqual(self.read_bytes(self.event_path(4)),
                         before)
        self.assertIn("signature:", self.attest_outcome(4))

        # Samples: writable non-sticky parent refuses with
        # nothing created; a sticky parent (1777, like /tmp)
        # is allowed.
        self.mock_spot()
        writable = os.path.join(self.tmp, "writable")
        os.mkdir(writable)
        os.chmod(writable, 0o777)
        samples = os.path.join(writable, "samples.jsonl")
        before = self.write_samples(samples)
        self.attest.SAMPLES_FILE = samples
        self.refuses(self.attest.cmd_sample, None,
                     needle="sticky")
        self.assertFalse(os.path.exists(samples + ".lock"))
        self.assertEqual(self.read_bytes(samples), before)
        sticky = os.path.join(self.tmp, "sticky")
        os.mkdir(sticky)
        os.chmod(sticky, 0o1777)
        samples = os.path.join(sticky, "samples.jsonl")
        self.write_samples(samples)
        self.attest.SAMPLES_FILE = samples
        self.quiet(self.attest.cmd_sample, None)
        self.assertTrue(os.path.exists(samples + ".lock"))

    def test_foreign_owned_event_lock_state_and_key_refused(self):
        self.announce(5)
        before = self.read_bytes(self.event_path(5))
        # Squatted foreign-owned lock: its owner could
        # unlink/replace the inode at will.
        self.chown_to_other(self.lock_path(5))
        try:
            self.attest_outcome_refuses(5, "owned by uid")
        finally:
            os.chown(self.lock_path(5), os.geteuid(), -1)
        # Foreign-owned event state.
        self.chown_to_other(self.event_path(5))
        try:
            self.attest_outcome_refuses(5, "owned by uid")
        finally:
            os.chown(self.event_path(5), os.geteuid(), -1)
        self.assertEqual(self.read_bytes(self.event_path(5)),
                         before)
        # Foreign-owned oracle key.
        self.chown_to_other(self.attest.KEY_FILE)
        try:
            self.attest_outcome_refuses(5, "owned by uid")
        finally:
            os.chown(self.attest.KEY_FILE, os.geteuid(), -1)
        self.assertIn("signature:", self.attest_outcome(5))

    def test_foreign_owned_directory_refused(self):
        self.announce(6)
        before = self.read_bytes(self.event_path(6))
        self.chown_to_other(self.attest.EVENTS_DIR)
        try:
            self.attest_outcome_refuses(6, "owned by uid")
        finally:
            os.chown(self.attest.EVENTS_DIR, os.geteuid(), -1)
        self.assertEqual(self.read_bytes(self.event_path(6)),
                         before)
        self.assertIn("signature:", self.attest_outcome(6))

    def test_samples_alias_names_and_lock_refused(self):
        self.mock_spot()
        before = self.write_samples()
        samples = self.attest.SAMPLES_FILE
        # Hard-linked samples refuse before the lock is made.
        alias = os.path.join(self.tmp, "samples-alias.jsonl")
        os.link(samples, alias)
        self.refuses(self.attest.cmd_sample, None,
                     needle="hard links")
        self.assertFalse(os.path.exists(samples + ".lock"))
        self.assertEqual(self.read_bytes(samples), before)
        os.unlink(alias)
        # Hard-linked samples lock refuses, samples untouched.
        with open(samples + ".lock", "w"):
            pass
        lock_alias = os.path.join(self.tmp, "lock-alias")
        os.link(samples + ".lock", lock_alias)
        self.refuses(self.attest.cmd_sample, None,
                     needle="hard links")
        self.assertEqual(self.read_bytes(samples), before)
        os.unlink(lock_alias)
        # Dangling symlink and fifo at the samples path refuse
        # in the loader (never "no samples", never a blocking
        # open).
        os.rename(samples, alias)
        os.symlink(os.path.join(self.tmp, "nowhere"), samples)
        self.refuses(self.attest._load_samples_with_sources,
                     needle="symlink")
        os.unlink(samples)
        os.mkfifo(samples)
        self.refuses(self.attest._load_samples_with_sources,
                     needle="not a regular file")
        os.unlink(samples)
        os.rename(alias, samples)
        self.quiet(self.attest.cmd_sample, None)

    def test_foreign_owned_samples_lock_squat_refused(self):
        self.mock_spot()
        before = self.write_samples()
        samples = self.attest.SAMPLES_FILE
        with open(samples + ".lock", "w"):
            pass
        os.chmod(samples + ".lock", 0o666)
        self.chown_to_other(samples + ".lock")
        try:
            self.refuses(self.attest.cmd_sample, None,
                         needle="owned by uid")
        finally:
            os.chown(samples + ".lock", os.geteuid(), -1)
        self.assertEqual(self.read_bytes(samples), before)
        self.quiet(self.attest.cmd_sample, None)

    def test_hard_linked_key_refused(self):
        alias = os.path.join(self.config, "key-alias.json")
        os.link(self.attest.KEY_FILE, alias)
        self.refuses(
            self.attest.cmd_announce,
            self.types.SimpleNamespace(vault_id=self.vid(7)),
            needle="hard links")
        self.assertFalse(os.path.exists(self.event_path(7)))
        os.unlink(alias)
        self.announce(7)
        self.assertTrue(os.path.exists(self.event_path(7)))

    def test_mid_burn_tampering_refuses_byte_identical(self):
        # Tampering appearing after the load, while the burn
        # temp file is being created (reached by wrapping the
        # temp-file creation _write_event itself calls, no
        # production test hook), refuses before the rename:
        # the announced state stays byte-identical and no
        # signature is released.
        self.announce(8)
        before = self.read_bytes(self.event_path(8))
        alias = os.path.join(self.attest.EVENTS_DIR, "alias.json")
        original_mkstemp = self.attest.tempfile.mkstemp

        def tamper_with(fn):
            def wrapped(*args, **kwargs):
                result = original_mkstemp(*args, **kwargs)
                fn()
                return result
            return wrapped

        def add_alias():
            os.link(self.event_path(8), alias)

        def replace_lock():
            os.unlink(self.lock_path(8))
            with open(self.lock_path(8), "w"):
                pass
            os.chmod(self.lock_path(8), 0o600)

        def loosen_parent():
            os.chmod(self.attest.EVENTS_DIR, 0o777)

        cases = [
            (add_alias, lambda: os.unlink(alias), "hard links"),
            (replace_lock,
             lambda: os.unlink(self.lock_path(8)), "hard links"),
            (loosen_parent,
             lambda: os.chmod(self.attest.EVENTS_DIR, 0o700),
             "sticky"),
        ]
        for tamper, restore, needle in cases:
            self.attest.tempfile.mkstemp = tamper_with(tamper)
            try:
                _msg, out = self.attest_outcome_refuses(8, needle)
            finally:
                self.attest.tempfile.mkstemp = original_mkstemp
                restore()
            self.assertNotIn("signature:", out)
            self.assertEqual(
                self.read_bytes(self.event_path(8)), before)
            # No temp litter left behind.
            self.assertEqual(
                [name for name in os.listdir(
                    self.attest.EVENTS_DIR)
                 if name.endswith(".tmp")], [])
        self.assertIn("signature:", self.attest_outcome(8))

    def test_event_replaced_mid_command_refused(self):
        # The event file swapped for a byte-identical copy
        # (different inode) between load and burn: the burn
        # must land on the inode that was loaded and judged,
        # so it refuses and releases nothing; a retry loads
        # the copy and attests normally.
        self.announce(9)
        before = self.read_bytes(self.event_path(9))
        original = oracle.attest_outcome

        def replacing(**kwargs):
            copy_path = os.path.join(self.attest.EVENTS_DIR,
                                     ".copy.tmp")
            with open(copy_path, "wb") as f:
                f.write(before)
            os.chmod(copy_path, 0o600)
            os.replace(copy_path, self.event_path(9))
            return original(**kwargs)

        oracle.attest_outcome = replacing
        try:
            _msg, out = self.attest_outcome_refuses(
                9, "was replaced")
        finally:
            oracle.attest_outcome = original
        self.assertNotIn("signature:", out)
        self.assertEqual(self.read_bytes(self.event_path(9)),
                         before)
        self.assertIn("signature:", self.attest_outcome(9))

    def test_mid_bootstrap_and_append_tampering_refused(self):
        import time as _time
        samples = self.attest.SAMPLES_FILE
        before = self.write_samples()
        base = int(_time.time()) - 120
        window = [(base + i, 90000.0) for i in range(61)]
        evidence = [{
            "ts": ts,
            "sources": ["coinbase", "kraken", "bitstamp"],
            "discarded": [], "fallback": False,
        } for ts, _price in window]
        saved = (oracle.fetch_minute_medians,
                 oracle.latest_full_window)
        oracle.fetch_minute_medians = \
            lambda minutes: (window, evidence)
        oracle.latest_full_window = \
            lambda s: (s[0][0], s[-1][0], s)
        self.addCleanup(
            lambda: setattr(oracle, "fetch_minute_medians",
                            saved[0]))
        self.addCleanup(
            lambda: setattr(oracle, "latest_full_window",
                            saved[1]))
        # Hard link added while the bootstrap temp file is
        # being created: refuse before the rename.
        alias = os.path.join(self.tmp, "samples-alias.jsonl")
        original_mkstemp = self.attest.tempfile.mkstemp

        def tampering_mkstemp(*args, **kwargs):
            result = original_mkstemp(*args, **kwargs)
            os.link(samples, alias)
            return result

        self.attest.tempfile.mkstemp = tampering_mkstemp
        try:
            self.refuses(
                self.attest.cmd_bootstrap,
                self.types.SimpleNamespace(minutes=60),
                needle="hard links")
        finally:
            self.attest.tempfile.mkstemp = original_mkstemp
            os.unlink(alias)
        self.assertEqual(self.read_bytes(samples), before)
        self.assertEqual(
            [name for name in os.listdir(self.tmp)
             if name.endswith(".tmp")], [])
        self.quiet(self.attest.cmd_bootstrap,
                   self.types.SimpleNamespace(minutes=60))

        # Alias added between the sample load and the append:
        # the append re-verifies and refuses byte-identically.
        self.mock_spot()
        before = self.read_bytes(samples)
        original_load = self.attest._load_samples_checked

        def aliasing_load():
            result = original_load()
            os.link(samples, alias)
            return result

        self.attest._load_samples_checked = aliasing_load
        try:
            self.refuses(self.attest.cmd_sample, None,
                         needle="hard links")
        finally:
            self.attest._load_samples_checked = original_load
            os.unlink(alias)
        self.assertEqual(self.read_bytes(samples), before)

    def test_keygen_refuses_unsafe_directory_chain(self):
        writable = os.path.join(self.tmp, "writable")
        os.mkdir(writable)
        os.chmod(writable, 0o777)
        # Key directory itself writable non-sticky.
        self.attest.KEY_FILE = os.path.join(writable,
                                            "oracle_key.json")
        self.refuses(self.attest.cmd_keygen, None,
                     needle="sticky")
        self.assertFalse(os.path.exists(self.attest.KEY_FILE))
        # Writable ancestor: nothing is created inside it.
        sub = os.path.join(writable, "sub")
        self.attest.KEY_FILE = os.path.join(sub,
                                            "oracle_key.json")
        self.refuses(self.attest.cmd_keygen, None,
                     needle="sticky")
        self.assertFalse(os.path.exists(sub))
        # Under a sticky ancestor, keygen creates its
        # directory 0700 and works.
        sticky = os.path.join(self.tmp, "sticky")
        os.mkdir(sticky)
        os.chmod(sticky, 0o1777)
        self.attest.KEY_FILE = os.path.join(
            sticky, "keys", "oracle_key.json")
        self.quiet(self.attest.cmd_keygen, None)
        self.assertTrue(os.path.exists(self.attest.KEY_FILE))
        mode = os.stat(os.path.join(sticky, "keys")).st_mode
        self.assertEqual(mode & 0o777, 0o700)


class TestCanonicalIntegerGate(unittest.TestCase):
    """Every integer argument has one canonical spelling.

    Premise check 2026-12-14, reproduced before the fix:
    argparse type=int is Python int(), so `--p0-cents
    9_000_000` and non-ASCII digit spellings parsed silently
    -- the price a reviewer reads in the transcript could be
    spelled differently from the value attested against.
    Non-canonical spellings now refuse at parse time, before
    any key is loaded or price fetched; canonical negatives
    still reach the domain gates."""

    def test_spellings_refuse_at_parse_time(self):
        import argparse
        import subprocess
        import attest
        self.assertEqual(attest._canonical_int("9000000"),
                         9_000_000)
        self.assertEqual(attest._canonical_int("-500"), -500)
        for spelling in ("9_000_000", "+9000000", "09000000",
                         "-0", "٩٠٠٠٠٠٠", " 9000000", "9e6", "",
                         "9" * 5000):
            with self.assertRaises(argparse.ArgumentTypeError,
                                   msg=repr(spelling[:20])):
                attest._canonical_int(spelling)
        # Through the real CLI: a non-canonical price refuses
        # before the evidence file is even read, while the
        # canonical spelling reaches the file refusal.
        here = os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))
        for spelling, marker in (
                ("9_000_000", "not a canonical integer"),
                ("9000000", "cannot read attestation file")):
            proc = subprocess.run(
                [sys.executable, os.path.join(here, "attest.py"),
                 "verify", "--file", "/nonexistent.json",
                 "--oracle-pubkey", "aa",
                 "--p0-cents", spelling],
                capture_output=True, text=True, timeout=60)
            self.assertNotEqual(proc.returncode, 0,
                                msg=repr(spelling))
            self.assertIn(marker, proc.stdout + proc.stderr,
                          msg=repr(spelling))
            self.assertNotIn("Traceback",
                             proc.stdout + proc.stderr)


class TestSingleOptionGate(unittest.TestCase):
    """Every option is given at most once, unabbreviated.

    Premise check 2026-12-14, reproduced before the fix on the
    sibling CLI: argparse is last-wins, so a repeated
    --p0-cents (or --vault-id, --file, --oracle-pubkey) would
    silently override the first value, and an unambiguous
    abbreviation parsed too. Repeats and abbreviations now
    refuse at parse time, before any key or file is read."""

    def test_repeats_and_abbreviations_refuse_at_parse_time(self):
        import subprocess
        here = os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))
        cases = [
            (["verify", "--file", "/nonexistent.json",
              "--oracle-pubkey", "aa", "--p0-cents", "9000000",
              "--p0-cents", "1"], "may be given only once"),
            (["verify", "--file", "/nonexistent.json",
              "--file", "/other.json", "--oracle-pubkey", "aa",
              "--p0-cents", "9000000"], "may be given only once"),
            (["verify", "--file", "/nonexistent.json",
              "--oracle-pubkey", "aa", "--p0", "9000000"],
             "required: --p0-cents"),
        ]
        for argv, marker in cases:
            proc = subprocess.run(
                [sys.executable, os.path.join(here, "attest.py")]
                + argv, capture_output=True, text=True,
                timeout=60)
            self.assertNotEqual(proc.returncode, 0, msg=argv)
            self.assertIn(marker, proc.stdout + proc.stderr,
                          msg=argv)
            self.assertNotIn("Traceback",
                             proc.stdout + proc.stderr)
        # The single, full spelling still reaches the file gate.
        proc = subprocess.run(
            [sys.executable, os.path.join(here, "attest.py"),
             "verify", "--file", "/nonexistent.json",
             "--oracle-pubkey", "aa", "--p0-cents", "9000000"],
            capture_output=True, text=True, timeout=60)
        self.assertIn("cannot read attestation file",
                      proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()

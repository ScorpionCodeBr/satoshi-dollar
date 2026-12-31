"""Deeply nested source pages refuse by name in both collectors.

Measured 2026-12-31 (round 64): the two backtest collectors are the
only backtest modules reading third-party network bytes, and both let
the RecursionError of json.loads escape raw on a page nested 16,000
deep -- collect_twap_2020_03._get_json caught ValueError for its
named fetch-failed refusal but not RecursionError, and
collect_ohlc.fetch_bars caught nothing at all.
"""
import sys
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import collect_ohlc
import collect_twap_2020_03


DEEP = ("[" * 16000 + "]" * 16000).encode()


class _Resp:
    status = 200

    def __init__(self, body):
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class CollectorNestingTests(unittest.TestCase):
    def test_twap_deep_page_refuses_as_fetch_failed(self):
        with mock.patch.object(urllib.request, "urlopen",
                               lambda *a, **k: _Resp(DEEP)), \
                mock.patch.object(collect_twap_2020_03.time, "sleep",
                                  lambda s: None):
            with self.assertRaises(RuntimeError):
                collect_twap_2020_03._get_json("https://example.invalid/x")

    def test_ohlc_deep_page_refuses_as_value_error(self):
        with mock.patch.object(urllib.request, "urlopen",
                               lambda *a, **k: _Resp(DEEP)):
            with self.assertRaises(ValueError):
                collect_ohlc.fetch_bars(0, 1, 1, 10 ** 15)


if __name__ == "__main__":
    unittest.main()

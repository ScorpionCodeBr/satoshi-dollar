# Historical backtest

The SATD vault cycle replayed on a real, provenance-gated price series
(Source A spot BTCUSDT 4h closes, 2020–2026), using the existing path
engine in `simulate.py` unchanged. The record — denominators, tails,
regimes, the fund, and every limit attached to the numbers — is
[HISTORICAL_BACKTEST.md](HISTORICAL_BACKTEST.md).

- `historical_backtest.py` — provenance-gated loader plus the replay;
  run it for the full output. No network, no real funds.
- `data/` — the committed snapshot and `PROVENANCE.json`, the manifest
  the loader enforces (source, collection date, hash, declared gaps).
- `tests/` — `python3 -m unittest discover -s prototype/backtest/tests`
  from the repository root.

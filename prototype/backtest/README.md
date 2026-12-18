# Historical backtest

The SATD vault cycle replayed on a real, provenance-gated price series
(Source A spot BTCUSDT 4h closes, 2020–2026), using the existing path
engine in `simulate.py` unchanged. The record — denominators, tails,
regimes, the fund, and every limit attached to the numbers — is
[HISTORICAL_BACKTEST.md](HISTORICAL_BACKTEST.md).

- `historical_backtest.py` — provenance-gated loader plus the replay;
  run it for the full output. No network, no real funds.
- `intrabar_backtest.py` — the bars of that replay opened up: was the
  0.5x floor touched inside a 4h bar? Engine unchanged, no network.
- `collect_ohlc.py` — the one-shot, gated collection of the OHLC twin
  (the only file that touches the network; it refuses to write unless
  every close is identical to the pinned snapshot).
- `stress_boundaries_backtest.py` and
  `stress_false_positives_backtest.py` — where the 20% stress line
  sits against the crash months, calm-day false positives, calm-month
  4h bounds, and the manipulation shape; no constant changed.
- `calm_months_backtest.py` — the calmest month of the pinned series
  (December 2022) and the calm quartile's edge (January 2026) at real
  one-minute closes, same collector, engine and line definitions;
  exact calm false positives at both ends, endpoint 5% against lag
  over 2% hour by hour (calm firings do not discriminate them), the
  18 interior months still owed, no constant changed.
- `data/` — the committed snapshots and their manifests
  (`PROVENANCE.json`, `PROVENANCE_OHLC.json`), which the loaders
  enforce (source, collection date, hash, declared gaps).
- `tests/` — `python3 -m unittest discover -s prototype/backtest/tests`
  from the repository root.

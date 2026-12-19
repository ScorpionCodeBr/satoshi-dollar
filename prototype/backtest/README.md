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
- `calm_months_backtest.py` — the calm quartile of the pinned series
  whole at real one-minute closes: the calmest month (December 2022),
  the quartile's edge (January 2026), the six interior months whose
  4h bound allowed an endpoint-5% hour, then the remaining 12
  interior months under a rule declared before fetching, same
  collector, engine and line definitions. Complete quartile:
  14,759 attested of 14,760 clock hours, 4 material hours, 0 false
  positives on every line, endpoint 5% missed 3, endpoint 3% missed
  1, lag over 2% and the combined line caught all 4, the one refused
  hour the most violent — a descriptive count of dependent hours in
  one in-sample quartile, never a probability; no constant changed.
- `twap_price_channel_backtest.py` — the lagged TWAP price combined
  with declared execution delays on all 25 locked minute months:
  attested staleness single digits and conditional on attesting, the
  stress window never attested on a clock hour, delay past the
  freshness bounds unhedged exposure; liquidity sized, never invented.
- `liquidity_book_backtest.py` — real order books of all four design
  venues at one calm 2026 instant, walked at stated sizes, and a
  fourth present source (E, not C, not adopted) in March 2020;
  [LIQUIDITY_AND_FOURTH_SOURCE.md](LIQUIDITY_AND_FOURTH_SOURCE.md).
- `crash_execution_lag_backtest.py` — crash execution bounded by
  source E's real March 2020 traded volume: participation schedules
  (a hindsight lower bound on time, drift measured, impact unmeasured
  on top), the lag size makes for the real legs' exits and hedge
  rebalances beside the fixed declared lags, and a constructive proof
  that a crash book is not identifiable from closes and volume;
  [CRASH_EXECUTION_LAG.md](CRASH_EXECUTION_LAG.md).
- `data/` — the committed snapshots and their manifests
  (`PROVENANCE.json`, `PROVENANCE_OHLC.json`), which the loaders
  enforce (source, collection date, hash, declared gaps).
- `tests/` — `python3 -m unittest discover -s prototype/backtest/tests`
  from the repository root.

# SATD keeper — decision engines (Phase 2 slices)

Pure, standard-library-only Python implementing already-specified rules
from `DLC_ORACLE_SPEC.md` and `DECISIONS.md` as deterministic decision
functions a keeper, oracle, or rollup contract would call.

- `auto_roll.py` — `decide(vault, attestation, now, breaker) -> Decision`
  (spec §2 state machine, §5.3 attestation types/freshness/price domains,
  §5.4 circuit breaker, §6.1 triggers, §6.3 auto-roll authorization) with
  actions `NOOP`, `ROLL`, `SETTLE_AT_MATURITY`, `PAUSED_BREAKER`
  (mint pause only; never blocks an exit), `ROUTE_TO_DEFAULT` (gap crash is
  §7 default handling, never a keeper settlement), and `REJECT` with a reason.
- `stress_twap.py` — `select_attested_price(...) -> StressTwapSelection`
  (DECISIONS.md §3): attests the 1-hour TWAP normally and the last-15-minute
  TWAP when the within-hour move exceeds 20% (strict), and reports the
  circuit breaker separately on its pinned hour-over-hour TWAP reading
  (mint pause + 6-of-7). The two 20% triggers are different comparisons;
  the module docstring disentangles them. Not wired into Phase 1 signing:
  the v0.1 attestation still signs the plain 1-hour TWAP with
  `twap_window_seconds` fixed at 3600, and the signed-window-length format
  change arrives with the Phase 2 threshold oracle.
- `tests/test_auto_roll.py`, `tests/test_stress_twap.py` — unittest suites
  (boundaries, breaker interaction, staleness, wrong types, non-ACTIVE
  states, floor/cap routing, crash/pump examples, determinism).

Run: `python3 -m unittest discover -s prototype/keeper/tests -v`

Undecided on purpose (open question, not settled here): roll fee (§11.7).
Signet/test design only — no mainnet, no real funds, no token.

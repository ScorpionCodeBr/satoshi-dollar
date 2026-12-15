# SATD auto-roll keeper — decision engine (Phase 2 slice)

Pure, standard-library-only Python implementing the already-specified
auto-roll rules from `DLC_ORACLE_SPEC.md` (§2 state machine, §5.3 attestation
types/freshness/price domains, §5.4 circuit breaker, §6.1 triggers, §6.3
auto-roll authorization) as a deterministic decision function a keeper or
rollup contract would call.

- `auto_roll.py` — `decide(vault, attestation, now, breaker) -> Decision`
  with actions `NOOP`, `ROLL`, `SETTLE_AT_MATURITY`, `PAUSED_BREAKER`
  (mint pause only; never blocks an exit), `ROUTE_TO_DEFAULT` (gap crash is
  §7 default handling, never a keeper settlement), and `REJECT` with a reason.
- `tests/test_auto_roll.py` — unittest suite (boundaries, breaker
  interaction, staleness, wrong types, non-ACTIVE states, floor/cap routing,
  determinism).

Run: `python3 -m unittest discover -s prototype/keeper/tests -v`

Undecided on purpose (open questions, not settled here): roll fee (§11.7),
rollup choice, BULL2 tradability. Signet/test design only — no mainnet, no
real funds, no token.

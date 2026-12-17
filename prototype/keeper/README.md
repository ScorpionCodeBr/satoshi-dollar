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
- `threshold_policy.py` — `validate_attestation_v2(attestation,
  breaker_active=..., maturity_at=..., quorum_reached_within_24h=...,
  now=...) -> Verdict` (spec §5.1 threshold tiers, §5.3 attestation v2,
  §5.4 stress-tier booking rule, §5.5 fallback): three tiers, each its
  own FROST group key (normal 5-of-7, stress 6-of-7, fallback 4-of-7),
  because an aggregate signature cannot prove a signer count — the tier
  is proven by which key verifies, and v2 carries no trusted
  `signer_count`. Strict v2 schema (signed `threshold_tier`, signed
  window 3600/900 with 900 only for settlement/roll_check per
  DECISIONS.md §3, no v1 `fallback` boolean), breaker requires stress
  to book, fallback opens only at `maturity_at + 72h` with no quorum in
  the first 24h and settles only. This module does no signature
  verification: the verdict names the tier key the caller must verify
  under. That wiring now exists in `../frost/attestation_v2.py`, which
  runs this policy, checks the `oracle_set_id` against the pinned tier
  keys, and BIP340-verifies the signature under only the declared
  tier's key. Not wired into Phase 1 signing; v1 is unchanged.
- `tests/test_auto_roll.py`, `tests/test_stress_twap.py`,
  `tests/test_threshold_policy.py` — unittest suites (boundaries,
  breaker interaction, staleness, wrong types, non-ACTIVE states,
  floor/cap routing, crash/pump examples, tier/fallback boundaries,
  strict-schema rejections, determinism).

The threshold signing math itself (FROST aggregate signatures under
the three tier group keys) is prototyped in `../frost/`; this package
only judges policy and names the tier key that must verify.

Run: `python3 -m unittest discover -s prototype/keeper/tests -v`

Undecided on purpose (open question, not settled here): roll fee (§11.7).
Signet/test design only — no mainnet, no real funds, no token.

## Audit remediation 2026-12-17

- The 900-second stress window covers `maturity` as well as
  `settlement`/`roll_check` (AUD-08); `default` and v3 `entry` stay
  at 3600. Reference losses recomputed in `stress_twap.py`: 1-hour
  TWAP 17.647% (21.765% with 600s delay), 15-minute 5.085% (9.831%
  with 600s, 6.508% with the v3 180s stress freshness), 300s 1.754%
  — and 300s is not adopted, because its manipulation cost is
  unmeasured.
- `delta_intra` (within-hour spot, selects the window) and
  `delta_hoh` (hour-over-hour TWAP, the breaker) are distinct named
  functions; roll checks run every 600 seconds, offset per vault by
  whole minutes so vaults do not stampede one candle close.
- `validate_attestation_v3` / `no_quorum_path`: no fallback tier, no
  clock or silence input that could lower the threshold; three
  oracles offline delay a vault through quorum wait and a public
  dispute window to the timelocked refund. The dispute window cannot
  move an L1 output without covenants, and the stress tier remains
  booking policy — the keeper can pause minting and reject
  accounting, it cannot make the normal grid unspendable.

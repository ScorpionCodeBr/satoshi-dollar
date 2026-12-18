# Response speed: guard and keeper, measured 2026-12-18

Response speed is quality, always checked (the author's standing
rule).  This pass measured the main paths of `prototype/guard/` and
`prototype/keeper/` and the hostile cost wherever third-party data
enters, fixed the real defects with declared ceilings checked
*before* the work they bound, and locked each one with a regression
that crashed or ran unbounded before and refuses by name after
(`tests/test_speed_ceilings.py` in both directories).  No test,
assertion or verification was cut for speed; honest inputs and
plausible attacks keep their exact earlier results and reasons,
which the new tests pin beside the hostile cases.

Times are wall clock on a shared 1.5-CPU machine, so read them as
orders of magnitude, not benchmarks.  Before/after, same inputs:

| Hostile input | Before | After |
| --- | --- | --- |
| Guard request, 300,000 fields | 66–275 ms and a **3,188,928-byte refusal detail**, burned into durable state, so one request bloated every later act | 0.06 ms, detail under 200 bytes |
| Guard request, mixed-type keys | `TypeError` crash from `sorted()` | named `malformed_request` |
| 10 MB hex string for a 33-byte key | ~29 ms (decoded and re-encoded before its size was judged) | 0.03 ms |
| Fee `10**5000` | `ValueError` crash formatting the refusal (4,300-digit limit) | named refusal, 128-bit magnitude ceiling |
| Bundle, 200,000 distinct entries | ~1,687 ms of verification before the set comparison refused it | 0.04 ms (counted against 21 × 603) |
| Guard state file, 80 MB | ~832 ms read whole and parsed, on every act | 0.3 ms refusal (`MAX_STATE_BYTES` = 16,000,000, size checked before reading) |
| Guard state, 100,000-deep JSON | `RecursionError` escaped as a crash | named unreadable-state `GuardError` |
| Keeper attestation, 300,000 fields (v2 / v3) | ~678 / ~730 ms, every caller name sorted and formatted into the verdict | 0.07 / 0.02 ms, count only |
| Keeper v3, 300,000 sources | ~713 ms | 0.10 ms (cap 16, four times the known set) |
| Keeper v3, list as attestation type | `TypeError: unhashable` crash | named `unknown_attestation_type` |
| Keeper `now = 10**5000` | `ValueError` crash formatting the age | `malformed_now` |

The buffered CET list is likewise counted against the 603-outcome
grid before any transaction is parsed.  Caller names and values are
never formatted back into a refusal detail or verdict in these
paths; counts are.  The fallback tier keeps its named refusal at
any attestation size (one dict lookup, checked first), and
duplicates/unknowns at plausible sizes keep their original reasons.

Main paths, honest inputs (per call, shared machine): keeper v3
validation ~0.04–0.07 ms, stress-TWAP selection ~0.003–0.026 ms,
next roll check ~0.002 ms, guard `derive_terms` ~0.03 ms, empty
guard state snapshot ~0.07–0.66 ms.  The expensive honest acts are
expensive by design and were not thinned: setup re-derives all 603
CET splits, bundle verification walks 12,663 entries, and BIP 340
is pure Python.  There is no regular expression anywhere in either
module, so no ReDoS surface; burns (64), top-ups (16) and hex
identifiers were already capped, and list equality against a
re-derived split compares lengths first.

Honest limits, named rather than called fast:

- Guard state is one JSON file loaded and rewritten whole on every
  act.  The 16 MB ceiling bounds that cost and the writer refuses
  to write memory no loader would read back, but there is no
  rotation, compaction or refusal rate limit in this emulation: a
  guard driven to the ceiling stops signing, it does not forget.
  A production guard needs per-vault storage and a refusal policy.
- One CET's raw bytes inside the 603 are parsed by the coverage
  verifier, outside this module; their size ceiling belongs there.
- `now` on the guard is the node's own clock by design, never a
  request field, so it carries no caller ceiling.
- Integers past 128 bits are refused as malformed.  Every sat,
  cent, timestamp and index in the design fits far inside that;
  a value past it was never a bigger amount, only caller-priced
  arithmetic.

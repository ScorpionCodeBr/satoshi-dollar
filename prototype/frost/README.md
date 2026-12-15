# SATD FROST — threshold Schnorr prototype (Phase 2 slice)

Pure, standard-library-only Python implementing the threshold signing
math behind the Phase 2 oracle tiers in `DLC_ORACLE_SPEC.md` §5.1:
**normal 5-of-7, stress 6-of-7, fallback 4-of-7**, each tier its own
FROST group key, so an attestation's tier is proven by which group
key verifies its signature (`prototype/keeper/threshold_policy.py`
judges that policy; this module produces and checks the signatures).
Curve arithmetic is reused from the Phase 1 BIP340 module
(`prototype/satd-oracle/bip340.py`) — one curve implementation — and
an aggregate signature is an ordinary 64-byte BIP340 signature under
the tier group key, verified by `bip340.schnorr_verify`. Its scalar
therefore adapts a CET exactly like the Phase 1 single-oracle
attestation: `s*G == R + e*P == T(m)` (spec §4.2/§5.3, tested).

- `frost.py` — dealer setup, signer sessions, partial verification
  with identifiable abort, aggregation, tier setups.
- `tests/test_frost.py` — unittest suite (thresholds and subsets,
  tier separation, forged 4-of-5 aggregate, tampered partial/share,
  swapped commitment, nonce-reuse refusal, deterministic vector,
  outcome adaptor relation, malformed-input refusals).

Run: `python3 -m unittest discover -s prototype/frost/tests -v`
(from the repo root; the pure-Python affine arithmetic is slow, so
the suite takes on the order of a minute).

## Math summary

Standard two-round FROST, adapted to BIP340 x-only keys:

- **Setup (trusted dealer, see limits).** Feldman VSS: degree-(t−1)
  polynomial `f` over Z_n, `f(0)` the group secret, share
  `s_i = f(i)` for signer ids 1..7 (never 0), coefficient commitments
  `C_j = a_j*G`, verification shares `Y_i = s_i*G`. If `f(0)*G` has
  odd y, all coefficients are negated so the group point is the
  even-y BIP340 lift of the x-only group key. Any share checks
  against the commitments: `s_i*G == sum_j i^j * C_j`.
- **Round 1.** Each signer in the subset `S` (|S| ≥ t) generates a
  hiding+binding nonce pair `(d_i, e_i)` from `secrets` and publishes
  compressed commitments `D_i = d_i*G`, `E_i = e_i*G`.
- **Round 2.** Binding factor `rho_i` is a domain-separated
  hash-to-scalar (`SATD-FROST/binding-v1`) over the group key, the
  32-byte message hash, the canonical sorted commitment list, and
  the signer id. Group nonce `R = sum_i (D_i + rho_i*E_i)`; if `R`
  has odd y, the nonce contribution flips sign in every partial
  (BIP340 even-y `R`). Challenge `c` is the BIP340 challenge over
  `R_x || P_x || msg`; `lambda_i` is the Lagrange coefficient of `S`
  at `x = 0`. Partial: `z_i = flip*(d_i + rho_i*e_i) + c*lambda_i*s_i`.
- **Aggregation.** Each partial is verified first,
  `z_i*G == flip*(D_i + rho_i*E_i) + c*lambda_i*Y_i`, and an invalid
  partial aborts naming its signer (identifiable abort). The
  aggregate `R_x || sum(z_i)` is checked with `bip340.schnorr_verify`
  before release.

Safety rails in the API: subsets below threshold, duplicate or
unknown signer ids, malformed/off-curve commitment points, and
messages that are not exactly 32 bytes (the attestation layer signs
SHA-256 hashes, spec §5.3) are all refused. A `Signer` object is one
session: it consumes its nonce pair on signing and refuses any
second use. Deterministic coefficients/nonces can be injected for
tests; the defaults are secure randomness.

## Honest limits

- **Trusted dealer, not DKG.** The dealer knows the group secret and
  every share. Spec §5.1 requires a separate distributed key
  generation per tier in production, where no party ever holds the
  group secret. This prototype proves the threshold math and BIP340
  compatibility locally; its keys must never protect value.
- **Custom prototype crypto, not audited, not for production.**
  Production means an audited FROST implementation (RFC 9591
  ciphersuite) with a real DKG, constant-time arithmetic, and
  reviewed nonce generation. The affine pure-Python arithmetic here
  is neither constant-time nor fast.
- **No transport or coordinator.** One process plays every role;
  there is no network protocol, no signer authentication, no
  commitment-list distribution, and no handling of a signer dropping
  out mid-session beyond aborting and starting a fresh session.
- **Nonce freshness is load-bearing.** Two partial signatures under
  one nonce pair leak the signer's share, the same burn rule as
  Phase 1. Because binding factors depend on the message, `R`
  differs per message: a threshold outcome attestation needs a fresh
  nonce pair per signer per outcome step, and price-evidence signing
  (§5.3) needs its own fresh pairs, never shared with an outcome
  session (spec §5.1 note). The API enforces single use per `Signer`
  object; a deployment must enforce it across restarts too.

Signet/test design only — no mainnet, no real funds, no token.

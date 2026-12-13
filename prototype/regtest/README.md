# WP5 regtest rehearsal

Signet acceptance (PHASE1_PLAN.md WP5) is blocked on faucet coins.
This rehearsal runs the exact WP5 on-chain leg on a local regtest
node, where coins are free, so the only thing left unproven is the
Signet broadcast itself.

```
python3 prototype/regtest/rehearse_wp5.py
```

What it does, in a throwaway regtest datadir (deleted afterwards):

1. Derives the canonical vault address from the test keys
   (user secret 1, HP secret 2, oracle secret 3 — public and
   worthless) via `satd-vault/examples/regtest_cet.rs`.
2. Mines regtest coins, funds a user and an HP wallet, and has each
   lock exactly C = 11,111,111 sats to the vault P2TR address in
   its own transaction (spec section 3), then confirms both.
3. Negative control: the two-input CET for the +10% section 8 row
   (user 10,101,010 / HP 12,121,212 sats), adapted with a wrong
   oracle secret, must be rejected by `testmempoolaccept`
   (`Invalid Schnorr signature`).
4. The same CET adapted with the oracle secret is accepted,
   broadcast, mined, and checked output by output: user exactly
   10,101,010 sats, HP 12,121,212 minus the 212-sat fee
   (212 vB at 1 sat/vB, fee from the HP share), spending both
   funding UTXOs.

First run 2026-12-12: 12/12 checks passed, CET confirmed at
regtest height 104.

What this does not prove: anything about Signet. Different chain,
test keys, no faucet, no public broadcast, no oracle attestation
from live prices. WP5 still needs Signet faucet coins; when they
arrive, the same builder (`regtest_cet cet ...`) produces the CET
for the real funding outpoints.

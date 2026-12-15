# Phase 2 emulated rollup engine

`token_ledger.py` is an in-memory emulation of the rollup accounting
in `DLC_ORACLE_SPEC.md` section 9: SATD balances, per-vault BULL2
series, vault lifecycle state, fee splitting, the insurance fund,
haircuts, rolls, and the section 5.4 circuit breaker. Pure Python,
integer cents only, no floats, deterministic, standard library only.

It implements the 2026-12-15 decisions in `DECISIONS.md`: Citrea is
the Phase 2 deployment target (this engine is rollup-agnostic and
deploys nothing), and BULL2 is a tradable token issued 1:1 against
funded vaults only, minted and burned with the vault lifecycle.
Transferring BULL2 never transfers the DLC counterparty role:
`hp_of_record` keeps the top-up and roll obligations. The roll fee
reading is still open (spec section 11.7), so a roll charges no fee
and records that explicitly instead of assuming a reading.

## Model in one paragraph

Activation against a caller-attested funded-lock id mints `M` SATD in
total: `M - mint_fee` to the user, the fee split 50% insurance fund /
remainder fee sink (floored share, parts sum exactly). BULL2 is
issued `M` units to the hedge provider of record. Redeem burns gross
SATD against one vault, takes the 10 bps fee from the burned amount,
and pays a net claim reduced by any recorded haircut (ceil). A roll
touches no SATD — the same supply stays outstanding against the
successor vault — and only swaps the BULL2 series, burning the old
one with per-holder settlement claims recorded. The stability fee
(300 bps annual, cumulative whole days, mirroring
`prototype/cli/ledger.py`) is paid by the vault user, split 20% fund /
80% sink. While the fund is at or above its 10.5%-of-supply target,
the fund share of new fees goes to the sink instead. Every accepted
operation appends to an event log; `audit()` replays the log and must
reproduce every balance and vault record exactly, and
`to_dict`/`from_dict` reject tampered state through the same check.
Rejected operations are atomic: state is byte-identical afterwards.

## Run the tests

```bash
python3 -m unittest discover -s prototype/engine/tests -v
```

## Limits (read before trusting any of this)

- Emulation only: no Citrea deployment, no contract, no token, no
  real funds, no audit.
- Accounts are bare string ids. There are no signatures or
  authentication; the caller is a trusted sequencer.
- A `lock_proof_id` is an opaque attestation id, not a verified L1
  lock proof. Nothing here checks that BTC was actually locked.
- The insurance fund here is a SATD-denominated accounting balance;
  spec section 7 holds the real fund in BTC and converts fee income
  through the redeem path. That conversion is not modeled.
- The fee sink is a single accounting account; distribution from it
  (for example the stability fee's share to the hedge provider) is
  outside this engine.
- No admin functions exist by design: no mint without activation, no
  balance editing, and the breaker enters only as an attested input
  event that pauses minting, never redemption.

"""What the contract chain costs, and whether gas decides the design.

Owner's question (2026-12-17): Ethereum gas is expensive, Solana is cheap
but looks unreliable -- so where, if anywhere, should bonded judges live?

Method, so nobody has to trust this file:

* Gas *units* are measured, not estimated: ``forge test --gas-report``
  on ``contracts/src/BondedTribunal.sol`` (solc 0.8.20, optimizer 200),
  successful-call figures, plus the 21,000-gas transaction intrinsic the
  report excludes. Calldata is small for these calls and is declared as
  excluded. The slash figure is a FLOOR: it verifies a signature, not a
  Bitcoin SPV/zero-knowledge inclusion proof, which is not implemented
  here and would cost more, by an amount this repository has not measured.
* Gas *prices* and fees are observations with dates in the
  comments below. They move. A number without a date is not used.
* The surprise in the observations, stated plainly: in December 2026
  Ethereum layer 1 is not expensive. It was, in 2021, by two orders of
  magnitude. Both regimes are priced here, because a design that only
  works in the cheap regime is a bet, and a design rejected only because
  of the expensive regime may be rejected for a memory.

The observation that decides most of it: a tribunal does not have to be
where the money lives, nor run every transaction. Bonds lock once a term,
evidence is rare, and daily use can stay on Bitcoin and its rollup. Count
the expensive operations per user per year before fearing their price.
"""

from fractions import Fraction

# --------------------------------------------------------------------------
# Measured gas units (forge test --gas-report, 2026-12-17, this directory)
# --------------------------------------------------------------------------

INTRINSIC_GAS = 21_000
MEASURED_GAS = {  # successful calls; mint = first/cold, transfer = warm
    "lock_bond": 70_676,
    "mint": 120_216,
    "redeem": 33_425,
    "transfer": 32_352,  # to an existing holder; a new holder costs more
    "authorize_spend": 46_399,
    "slash_unauthorized": 110_675,  # FLOOR: no Bitcoin SPV proof inside
    "slash_equivocation": 114_428,
    "claim_compensation": 50_317,
    "withdraw_bond": 42_102,
    "deploy": 1_354_452,
}

# --------------------------------------------------------------------------
# Observed prices, read 2026-12-17 from public fee trackers and
# secondary summaries (named sources are not carried in this
# repository; every figure keeps its date so it can be re-read
# against any tracker, and none is load-bearing to an order of
# magnitude):
#
# Ethereum L1 daily average gas price: 1.216 gwei on 2026-12-16, 8.321 on
#   2026-12-04 (the busy day of that month), 0.8626-2.678 on the other
#   December days listed.
# Ethereum base fee 0.15 gwei, ETH $1,441, 2026-12-17 13:00 UTC.
# 2021 average of daily median gas prices: 92.01 gwei (2026: 0.304).
# 2021-05-12: 281.83 gwei daily average, ETH $3,811.29 that day.
# Ethereum L2 typical swap, 2026-11-25..27: about $0.003 / $0.008 on the
#   two largest optimistic rollups, $0.02-$0.03 on large ZK rollups;
#   canonical optimistic exit about 7 days; the largest rollups rated
#   Stage 1, none of the largest Stage 2 (2026-11-04 staging).
# Single centralized sequencer on essentially every major L2; forced
#   inclusion through L1 exists on Stage 1 networks and takes hours to
#   about a day (readings 2026-10-13 and 2026-11-15).
# Solana, 36 blocks sampled 2026-12-17: median landed fee 5,242 lamports
#   (about $0.000284 at SOL $54.23), 99th percentile 213,196 lamports
#   (about $0.0116); base fee 5,000 lamports per signature.
# Solana outages: eight full/effective outages Dec 2020-Feb 2024, about
#   64.5 hours total, last network-wide halt 2024-02-06 (about 5 hours);
#   no acknowledged halt since. 658 validators with active stake and a
#   Nakamoto coefficient of 18 on 2026-11-23 (trackers differ by method);
#   on 2026-08-12 a hosting failure took about 90 validators offline for
#   33 minutes without stopping blocks, roughly 4.5 percentage points of
#   stake from a finality halt.
# Bitcoin fees 2026-12-17 09:55 UTC: 2 sat/vB next block, 1 sat/vB
#   standard, BTC $44,964.
#   The repository's own stress example (20 sat/vB, $90,000) is kept as a
#   labelled example, not an observation.
# --------------------------------------------------------------------------

ETH_USD_2026_12_17 = Fraction(1441)
GAS_SCENARIOS = {
    # name: (gwei, ETH in USD, label)
    "l1_observed_2026_12_16": (Fraction("1.216"), ETH_USD_2026_12_17,
                                "daily average, 2026-12-16"),
    "l1_busy_2026_12_04": (Fraction("8.321"), ETH_USD_2026_12_17,
                            "busiest December 2026 day listed"),
    "l1_2021_gas_at_2026_eth": (Fraction("92.01"), ETH_USD_2026_12_17,
                                "2021 average daily median gas, priced at "
                                "Dec 2026 ETH: a stress, not 2021 dollars"),
    "l1_2021_05_12_actual": (Fraction("281.83"), Fraction("3811.29"),
                             "one real 2021 day, its own ETH price"),
}

L2_SWAP_USD_RANGE = (Fraction("0.003"), Fraction("0.03"))  # 2026-11-25..27
SOLANA_MEDIAN_TX_USD = Fraction("0.000284")   # 2026-12-17 sample
SOLANA_P99_TX_USD = Fraction("0.0116")        # 2026-12-17 sample
BTC_SAT_PER_VB_2026_12_17 = Fraction(2)       # next block
BTC_USD_2026_12_17 = Fraction(44_964)
GUARDED_ROLL_VB = 339   # measured in regtest, GUARDED_VAULT.md (a floor)
ROLLS_PER_YEAR = Fraction(5214, 100)  # weekly, 52.14


def evm_op_cost_usd(op: str, scenario: str) -> Fraction:
    gwei, eth_usd, _ = GAS_SCENARIOS[scenario]
    gas = MEASURED_GAS[op] + (0 if op == "deploy" else INTRINSIC_GAS)
    return Fraction(gas) * gwei * eth_usd / 10**9


def bitcoin_roll_cost_usd(
    sat_per_vb: Fraction = BTC_SAT_PER_VB_2026_12_17,
    btc_usd: Fraction = BTC_USD_2026_12_17,
    vb: int = GUARDED_ROLL_VB,
) -> Fraction:
    return Fraction(vb) * sat_per_vb * btc_usd / 10**8


# --------------------------------------------------------------------------
# How many expensive operations, per whom, per year
# --------------------------------------------------------------------------


def annual_operations(
    design: str,
    transfers_per_year: int = 100,  # EXAMPLE holder activity
    incidents_per_year: int = 0,    # a normal year has no theft
) -> dict:
    """Contract-chain operations by actor. The counts are the argument.

    * ``native``: no contract chain at all. A vault rolls weekly on
      Bitcoin (52.14 transactions, 339 vB measured, shared by everyone
      the vault backs); holder transfers live on the rollup, whose fees
      this repository has not measured and therefore does not price.
    * ``hybrid_tribunal``: the holder's year is identical to native --
      zero contract operations. A judge locks a bond once a term and, in
      the batched shape, registers one committed-set root per weekly
      epoch for *all* vaults together: about 53 transactions per judge
      per year, shared by the whole supply. Evidence appears only in an
      incident year. Unbatched per-vault registration would multiply the
      judge's count by the vault count; batching by root is a design
      requirement, named here so it is not discovered later.
    * ``wrapped_full``: the token itself lives on the contract chain, so
      every holder transfer is a contract operation, plus mint/redeem,
      plus the vault's weekly roll in contract (priced with the measured
      mint as a declared proxy, since no EVM vault roll exists here).
    """
    if design == "native":
        return {"holder_contract_ops": {}, "judge_contract_ops": {},
                "bitcoin_rolls_per_vault": ROLLS_PER_YEAR}
    if design == "hybrid_tribunal":
        judge = {"lock_bond": 1, "authorize_spend": 52}  # epoch roots
        holder = {}
        if incidents_per_year:
            judge["slash_unauthorized"] = incidents_per_year
            holder["claim_compensation"] = incidents_per_year
        return {"holder_contract_ops": holder, "judge_contract_ops": judge,
                "bitcoin_rolls_per_vault": ROLLS_PER_YEAR}
    if design == "wrapped_full":
        holder = {"transfer": transfers_per_year, "redeem": 1}
        if incidents_per_year:
            holder["claim_compensation"] = incidents_per_year
        return {"holder_contract_ops": holder,
                "judge_contract_ops": {"lock_bond": 1, "mint": 52},
                "bitcoin_rolls_per_vault": Fraction(0)}
    raise ValueError(f"unknown design {design!r}")


def annual_contract_cost_usd(design: str, scenario: str, **kw) -> dict:
    ops = annual_operations(design, **kw)
    out = {}
    for actor in ("holder_contract_ops", "judge_contract_ops"):
        out[actor.replace("_ops", "_usd")] = sum(
            (evm_op_cost_usd(op, scenario) * count
             for op, count in ops[actor].items()), Fraction(0))
    out["bitcoin_rolls_usd_per_vault"] = (
        ops["bitcoin_rolls_per_vault"] * bitcoin_roll_cost_usd())
    return out


def annual_flat_fee_usd(design: str, fee_per_tx: Fraction, **kw) -> dict:
    """L2 / Solana shape: an observed per-transaction fee, not gas units.
    The L2 figure observed is a *swap*; a plain transfer is cheaper, so
    using it is a declared ceiling, not an estimate of a transfer."""
    ops = annual_operations(design, **kw)
    return {actor.replace("_ops", "_usd"):
            fee_per_tx * sum(ops[actor].values())
            for actor in ("holder_contract_ops", "judge_contract_ops")}


def gas_versus_capital(
    supply_usd: Fraction = Fraction(1_000_000),  # EXAMPLE
    stake_fee_fraction: Fraction = Fraction(21, 100),  # economics.py default
    scenario: str = "l1_2021_gas_at_2026_eth",
    judges: int = 7,
) -> dict:
    """The comparison that ends the gas argument for the tribunal: even
    at 2021 gas prices, every judge's whole year of tribunal transactions
    is rounding error next to one year of paying for the stake itself.
    Gas can decide where *daily payments* live. It cannot decide whether
    bonded judges are affordable; capital already decided that."""
    per_judge = annual_contract_cost_usd(
        "hybrid_tribunal", scenario)["judge_contract_usd"]
    return {
        "tribunal_gas_all_judges_usd": per_judge * judges,
        "stake_capital_cost_usd": supply_usd * stake_fee_fraction,
    }


RELIABILITY = {
    "ethereum_l1": (
        "No network halt in the record cited (two finality delays); the "
        "risk that matters here is fee spikes in a crisis, and a slash "
        "transaction defending a large bond can outbid almost anyone."),
    "ethereum_l2": (
        "Cents or less, but the largest rollups are Stage 1 with a single "
        "centralized sequencer: it can delay or censor until forced "
        "inclusion through L1 (hours to about a day), canonical optimistic "
        "exit takes about 7 days, and contracts can still change under a "
        "security council with limited notice. A tribunal there needs "
        "unbonding and evidence windows measured in weeks, so that delay "
        "is survivable and exit is real."),
    "solana": (
        "Cheapest by far (median about $0.0003 on 2026-12-17), eight "
        "outages totalling about 64.5 hours through 2024-02-06 and no "
        "acknowledged halt since; about 658 staked validators and a "
        "Nakamoto coefficient of 18 on 2026-11-23, with an August 2026 "
        "hosting failure coming within about 4.5 stake points of a "
        "finality halt. Better than its reputation, more concentrated "
        "than Ethereum, and its halts have been hours -- survivable for a "
        "tribunal with week-long windows, harder to accept as the only "
        "home of the token itself."),
    "bitcoin": (
        "The backing's home in the native and hybrid designs; weekly "
        "rolls are its recurring cost (339 vB measured), cheap at "
        "2026-12-17 fees and material at the repository's stress example."),
}


if __name__ == "__main__":
    for scenario in GAS_SCENARIOS:
        print(scenario, {op: round(float(evm_op_cost_usd(op, scenario)), 4)
                         for op in ("transfer", "mint", "lock_bond",
                                    "slash_unauthorized")})
    for design in ("native", "hybrid_tribunal", "wrapped_full"):
        for scenario in ("l1_observed_2026_12_16", "l1_2021_gas_at_2026_eth"):
            c = annual_contract_cost_usd(design, scenario)
            print(design, scenario,
                  {k: round(float(v), 2) for k, v in c.items()})
    print("bitcoin roll, observed:", float(bitcoin_roll_cost_usd()),
          "stress example:", float(bitcoin_roll_cost_usd(Fraction(20), Fraction(90_000))))
    print({k: float(v) for k, v in gas_versus_capital().items()})

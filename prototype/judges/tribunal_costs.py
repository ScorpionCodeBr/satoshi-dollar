"""Economics of the theft tribunal: bond capital, relay, deadlines, gas.

Companion to ``prototype/remediation/THEFT_TRIBUNAL.md``.  Rules of this
file, same as ``chain_costs.py``:

* No invented measurement.  ``MEASURED_GAS`` below is the real
  transaction gas of the end-to-end rehearsal
  (``prototype/regtest/rehearse_tribunal.py``, run 2026-12-17: Bitcoin
  Core regtest plus a local contract chain, optimizer on); this module
  only multiplies those units by dated observed prices.  Frequencies
  and parameters around them stay labeled EXAMPLE.
* Prices keep their dates.  Observed, read 2026-12-17 from public fee
  trackers and a public market-data feed (network profiles, not brands,
  as elsewhere in this repository):

  - Ethereum L1 gas 0.305 gwei and ETH $1,441.81, 2026-12-17 about
    14:39-14:43 UTC (one tracker's own RPC reading; other trackers the
    same day read 0.063-0.97 gwei base fee at different hours, which is
    the point: the day itself moved by an order of magnitude).
  - ETH $1,502.82 at 2026-12-17 17:24 UTC on a market-data feed, after
    a reported +14.1% day; 2026-12-16 close $1,360.46.  A bond asset
    that moves 14% in a day is not a rounding error, and this file
    prices that instead of waving at it.
  - The December 2026 and 2021 gas regimes already recorded in
    ``chain_costs.py`` (1.216 gwei on 2026-12-16, 8.321 on 2026-12-04,
    92.01 average daily median in 2021, 281.83 on 2021-05-12) are
    reused from there, not re-typed.

* Capital first.  The tribunal's gas is exception money; its bond is
  the product's price.  ``security_profile.py`` chose 13-of-15, safety
  1.5, reachable 2 per $1: stake 45/13 = $3.4615 per $1, 17.308%/yr at
  an EXAMPLE 5%/yr cost of capital, in bitcoin, price-invariant.  This
  file answers what moving that bond onto the tribunal chain does to
  the number -- it does not improve it.
"""

from fractions import Fraction

import chain_costs as cc

# --------------------------------------------------------------------------
# Dated observations added 2026-12-17 (see docstring); regimes live in
# chain_costs.GAS_SCENARIOS and are reused.
# --------------------------------------------------------------------------

ETH_USD_2026_12_17_1439UTC = Fraction("1441.81")
L1_GWEI_2026_12_17_1443UTC = Fraction("0.305")
ETH_USD_2026_12_17_1724UTC = Fraction("1502.82")  # +14.1% reported day

TRIBUNAL_SCENARIOS = {
    "l1_spot_2026_12_17": (L1_GWEI_2026_12_17_1443UTC,
                            ETH_USD_2026_12_17_1439UTC,
                            "spot reading, 2026-12-17 ~14:40 UTC"),
    **{k: cc.GAS_SCENARIOS[k] for k in (
        "l1_observed_2026_12_16", "l1_busy_2026_12_04",
        "l1_2021_gas_at_2026_eth", "l1_2021_05_12_actual")},
}

# MEASURED transaction gas, rehearse_tribunal.py 2026-12-17 (26/26
# PASS).  Shapes matter and are stated: 7 judges, 3 beneficiaries;
# registration is the first (dearer) of two vaults, confirmation the
# dearest consent (the activating one), headers a batch of ten, and
# the proof at 12 confirmations -- at the recommended 144 the relay's
# ancestor walk adds roughly one cold storage read (~2,100 gas) per
# extra block of depth, arithmetic on top of the measurement, not a
# second measurement.  A 13-of-15 registration was not measured and
# will cost more.
MEASURED_GAS = {
    "lock_bond": 49_677,
    "register_vault": 915_384,
    "confirm_vault_each_judge": 130_288,
    "submit_headers_per_header": 111_080,
    "prove_theft": 604_054,
    "claim_compensation": 91_260,
    "request_unbonding": 51_586,
    "withdraw_bond": 33_688,
}

BTC_HEADERS_PER_YEAR = 52_560  # 144/day x 365, target interval
BTC_HEADERS_PER_WEEK = 1_008


def gas_cost_usd(gas_units: int, scenario: str) -> Fraction:
    """Dated dollars for measured gas units."""
    if gas_units < 0:
        raise ValueError("gas units cannot be negative")
    gwei, eth_usd, _ = TRIBUNAL_SCENARIOS[scenario]
    return Fraction(gas_units) * gwei * eth_usd / 10**9


def operation_costs(measured_gas: dict, scenario: str) -> dict:
    """Price a dict of MEASURED gas units; this module invents none."""
    return {op: gas_cost_usd(gas, scenario)
            for op, gas in measured_gas.items()}


def relay_cost_usd(gas_per_header: int, scenario: str,
                   headers: int = BTC_HEADERS_PER_YEAR) -> Fraction:
    """Keeping a header relay current: every Bitcoin header, eventually,
    however batched.  This is the tribunal's one non-exception cost,
    shared by all vaults, and the reason 'exceptions only' needs the
    qualifier in THEFT_TRIBUNAL.md."""
    return gas_cost_usd(gas_per_header * headers, scenario)


# --------------------------------------------------------------------------
# Bond capital: one bond or two, and what a foreign asset costs
# --------------------------------------------------------------------------

SAFETY = Fraction(3, 2)          # security_profile.py, unchanged
REACHABLE_PER_DOLLAR = Fraction(2)   # whole 2C vault per $1 of supply
EXAMPLE_COST_OF_CAPITAL = Fraction(5, 100)  # EXAMPLE, as in prior docs


def stake_per_dollar(n: int = 15, t: int = 13,
                     safety: Fraction = SAFETY) -> Fraction:
    if not 0 < t <= n:
        raise ValueError("need 0 < t <= n")
    return Fraction(n, t) * safety * REACHABLE_PER_DOLLAR


def stake_fee_per_year(n: int = 15, t: int = 13,
                       cost_of_capital: Fraction = EXAMPLE_COST_OF_CAPITAL,
                       adverse_move: Fraction = Fraction(0),
                       bonds: int = 1) -> Fraction:
    """Annual stake fee per $1 of supply.

    ``adverse_move`` is the fraction the bond asset may fall against
    bitcoin between the moment coverage is checked and the moment a
    theft is slashed (ETH down, BTC up, or both -- only the ratio
    matters).  To still hold ``safety x reachable`` after that move,
    the bond posted must be divided by ``1 - adverse_move``.  This is
    not pessimism layered on the 1.5: the 1.5 prices bribes, external
    profit and slashing certainty (SECURITY_PROFILE.md); spending it
    on exchange-rate drift leaves those unpriced.

    ``bonds=2`` is the refused design: a full bitcoin equivocation bond
    plus a full tribunal bond.
    """
    if not 0 <= adverse_move < 1:
        raise ValueError("adverse move must be in [0, 1)")
    if bonds < 1:
        raise ValueError("at least one bond")
    return (bonds * stake_per_dollar(n, t) * cost_of_capital
            / (1 - adverse_move))


def coverage_after_move(adverse_move: Fraction,
                        safety: Fraction = SAFETY) -> Fraction:
    """What an un-topped-up bond actually covers, in multiples of the
    reachable vault, after the bond asset falls ``adverse_move``
    against bitcoin.  At 1/3 the 1.5 margin is exactly gone; beyond
    it the coalition profits even when slashing is certain."""
    if not 0 <= adverse_move < 1:
        raise ValueError("adverse move must be in [0, 1)")
    return safety * (1 - adverse_move)


def bond_table() -> list:
    """Rows for THEFT_TRIBUNAL.md; EXAMPLE cost of capital throughout."""
    rows = []
    for name, kw in [
        ("bitcoin bond, 13-of-15 (security profile)", {}),
        ("one tribunal bond, no adverse-move margin", {}),
        ("one tribunal bond, survives 20% adverse move",
         {"adverse_move": Fraction(1, 5)}),
        ("one tribunal bond, survives 30% adverse move",
         {"adverse_move": Fraction(3, 10)}),
        ("one tribunal bond, survives 50% adverse move",
         {"adverse_move": Fraction(1, 2)}),
        ("two full bonds, no adverse-move margin", {"bonds": 2}),
        ("two full bonds, tribunal leg survives 30%", None),
        ("one tribunal bond, 5-of-7, survives 30%",
         {"n": 7, "t": 5, "adverse_move": Fraction(3, 10)}),
    ]:
        if kw is None:  # bitcoin leg unmoved + tribunal leg margined
            fee = (stake_fee_per_year()
                   + stake_fee_per_year(adverse_move=Fraction(3, 10)))
        else:
            fee = stake_fee_per_year(**kw)
        rows.append((name, fee))
    return rows


# --------------------------------------------------------------------------
# Deadlines: the inequality, executable
# --------------------------------------------------------------------------

# Recommended parameters, reconciled with the BUILT contract
# (2026-12-17, challenge phase added the same day).  The contract
# takes confirmations, unbonding, bounty and the challenge window
# from its deployer; a proved theft is LODGED against the relay tip
# it stood on, and the sentence executes only after the window,
# unless a heavier chain dismisses it.  Three inequalities, because
# the relay walks at most 4,032 blocks back from its tip:
#
#   lodging pipeline (19) < walk floor (21)   -- the proof can land
#   challenge response (16) < window (18) < walk floor (21)
#   unbonding (45) > walk ceiling (42)        -- the bond outlasts it
#
# The middle one is the window's whole design.  Noticing a lodged
# case plus landing the honest headers under censorship must fit
# inside the window with slack, and the window must fit inside the
# walk even when blocks come fast, or the challenger arrives after
# the walk can no longer tell the chains apart.  Questions after
# lodging are asked about the lodged tip, fresh at lodging, never
# about the theft block, so a late proof near the walk's edge still
# gets its full window.  A lodged case freezes the named bonds
# outright, which is why the window needs no room inside unbonding:
# a liability end that passes during the window is not a door.
# Days are tribunal-chain days; Bitcoin blocks are converted only
# for these inequalities, padded, never equated.
MIN_BTC_CONFIRMATIONS = 144        # ~1 day at target; reorg, not finality
CONFIRMATION_DAYS_PADDED = Fraction(3)   # slow blocks, relay catch-up
DETECTION_DAYS = Fraction(2)       # watchers are paid, not assumed instant
CENSORSHIP_DAYS = Fraction(14)     # tribunal-chain inclusion under pressure
CHALLENGE_DAYS_BUILT = Fraction(18)  # lodged proof to executable sentence
PROOF_WINDOW_BLOCKS = 4_032        # HeaderRelay.MAX_ANCESTOR_WALK
PROOF_WINDOW_DAYS_FLOOR = Fraction(21)   # 4,032 fast blocks, padded down
PROOF_WINDOW_DAYS_CEILING = Fraction(42) # 4,032 slow blocks, padded up
UNBONDING_DAYS = Fraction(45)


def proof_pipeline_days() -> Fraction:
    """Theft to LODGED proof, every term padded: confirmations,
    detection, censorship.  The challenge window is not in this sum,
    deliberately: it runs after lodging, against the lodged tip, and
    has its own inequality below.  Adding it here would price a
    contract that re-asked the theft block's depth at sentence time,
    which is the shape that was refused."""
    return CONFIRMATION_DAYS_PADDED + DETECTION_DAYS + CENSORSHIP_DAYS


def challenge_response_days() -> Fraction:
    """Lodged fork to honest headers landed: noticing the case plus
    tribunal-chain inclusion under the same censorship padding the
    proof itself gets.  A window shorter than this is a challenge
    phase in name only."""
    return DETECTION_DAYS + CENSORSHIP_DAYS


def deadlines_coherent(unbonding_days: Fraction = UNBONDING_DAYS,
                       challenge_days: Fraction = CHALLENGE_DAYS_BUILT) -> bool:
    """All three inequalities, with slack, not equality, because
    every term is an estimate: the padded lodging pipeline lands
    inside the relay's 4,032-block walk even at its fastest plausible
    pace; the challenge response fits inside the window and the
    window inside that same walk; and a judge cannot leave before
    the proof window has closed even at its slowest.  The per-vault
    liability end is the second clock in the contract and must be set
    at least this far past the last live day; a vault still unspent
    as it approaches must be re-registered and re-consented, never
    simply outlived."""
    return (proof_pipeline_days() < PROOF_WINDOW_DAYS_FLOOR
            and challenge_response_days() < challenge_days
            < PROOF_WINDOW_DAYS_FLOOR
            and unbonding_days > PROOF_WINDOW_DAYS_CEILING)


def bounty_covers_proof(bounty_usd: Fraction, prove_gas: int,
                        relay_headers: int, gas_per_header: int,
                        scenario: str) -> bool:
    """The presenter bounty must beat proof gas PLUS relay catch-up in
    the stress regime, not the spot regime: theft is exactly when gas
    and attention are expensive, and an unprofitable proof is a proof
    nobody presents."""
    cost = (gas_cost_usd(prove_gas, scenario)
            + relay_cost_usd(gas_per_header, scenario, relay_headers))
    return bounty_usd > cost

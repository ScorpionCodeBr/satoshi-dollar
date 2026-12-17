"""Honest sizing model for bonded judges ("skin in the game") in SATD.

Question answered here, with arithmetic instead of adjectives: if the
guards/oracles of the guarded vault v2 (``prototype/remediation/
GUARDED_VAULT.md``: user + hedge provider each lock C, 2C total, for M
dollars of SATD with C ~= M at entry; 5-of-7 guards, threshold-custody
escrow) must post a slashable stake, how large must that stake be, who
pays for it, and how does that compare with wrapped-bitcoin designs?

Ground rules of this module:

* Exact arithmetic: integer cents and ``Fraction`` ratios, ceiling
  division wherever rounding could flatter the bonded party.
* No market price is invented. Supply is in dollars; the bitcoin price
  enters only as a *factor* relative to vault entry. Example parameters
  are labelled EXAMPLE and every function takes its parameters openly.
* Deterrence and compensation are different claims and are kept apart.
  Stake > gain deters a rational coalition. It does not prove victims
  are made whole after a theft by an irrational, coerced, bribed-from-
  outside, or key-compromised coalition -- that needs the slashed stake
  to still be worth the loss at slash time, in an asset victims accept.
* Slashing enforceability is not assumed away. On Bitcoin today, without
  covenants, equivocation can be made self-proving (key extraction from
  two signatures), but a theft spend or one false price signed once is
  not a script-decidable fact: somebody must judge the judges. A contract
  chain can judge objective evidence automatically; it still cannot see
  a Bitcoin transaction without an SPV/zero-knowledge proof, and it
  cannot know a price was false without a price source of its own.

The uncomfortable headline the arithmetic produces (defaults below:
5-of-7, safety factor 1.5, price at entry, all supply reachable): each
judge must stake 60% of the entire dollar supply, the seven together
4.2x supply, on top of 2x vault collateral. At an EXAMPLE 5%/yr cost of
capital that stake alone costs 21% of supply per year. Stake does not
amortize: it must scale with supply, dollar for dollar, forever. The
levers that actually move the number are shrinking what a coalition can
reach (exposure caps per epoch, separating duties) and making the stake
earn its keep (yield-bearing collateral) -- not wishing the ratio away.
"""

from dataclasses import dataclass
from fractions import Fraction

# --------------------------------------------------------------------------
# Labelled example parameters. None of these is a market observation.
# --------------------------------------------------------------------------

EXAMPLE_SUPPLY_CENTS = 100_000_000  # EXAMPLE: $1,000,000 of SATD
EXAMPLE_COST_OF_CAPITAL = Fraction(5, 100)  # EXAMPLE: 5%/yr
EXAMPLE_SAFETY_FACTOR = Fraction(3, 2)  # EXAMPLE: coalition stake = 1.5x gain
EXAMPLE_BOND_RATIO = Fraction(3, 2)  # EXAMPLE: custodian bonds 150% of custody
# From AUDIT_REMEDIATION_2026-12-17.md (measured regtest weights, floors):
GUARDED_MINIMUM_VAULT_CENTS = 6_363_500  # $63,635 at its stated example fees
CANONICAL_VAULT_CENTS = 1_000_000  # $10,000 canonical vault of the audits

SCENARIOS = (
    "escrow_only",
    "false_floor_then_escrow",
    "false_attestation_redirection",
    "pair_collusion_external",
)


def _ceil_frac(x: Fraction) -> int:
    return -(-x.numerator // x.denominator)


def coalition_gain_cents(
    supply_cents: int,
    scenario: str = "false_floor_then_escrow",
    price_factor: Fraction = Fraction(1),
    reachable_fraction: Fraction = Fraction(1),
    buffer_fraction: Fraction = Fraction(0),
) -> int:
    """Maximum external gain of the stealing coalition, in cents.

    Assumptions, explicit because the whole model stands on them:

    * ``price_factor`` is the true bitcoin price divided by the vault
      entry price. Vaults lock 2C with C = supply at entry, so the vault
      is worth ``2 * price_factor * supply`` dollars now. The +-30% roll
      triggers are policy, not physics: a coalition that wants a bigger
      vault simply does not roll. Default 1 is the neutral case, not a
      worst case.
    * ``reachable_fraction`` is the share of supply the coalition can take
      in one duty epoch, before stake is slashed or keys are rotated.
      Default 1, and that is not paranoia: pre-signed CETs cannot be
      halted, an oracle can release an attestation scalar early, and all
      vaults can be drained in the same blocks. Staggered maturities only
      lower this if epoch keys really rotate and old keys really die.
    * ``buffer_fraction`` adds the pre-funded stability buffer (in the
      simulated system, not yet in the Rust guarded CETs) to what sits in
      the vault. Default 0 matches the regtest-proved vault.

    Scenarios (S = supply, f = price factor):

    * ``escrow_only`` -- 5 guards alone steal settlement proceeds from
      the threshold-custody escrow. The holder leg is capped at par:
      ``min(S, 2fS)``. This is the gain if attestations are honest.
    * ``false_floor_then_escrow`` -- the same five people are also the
      oracle set (the v2 design choice). They attest the floor, the
      whole vault (``2fS``) pays the escrow they custody, and they take
      it. No user, no hedge provider, no extra signature needed. This,
      not escrow alone, is the sizing case for v2 as designed.
    * ``false_attestation_redirection`` -- false floor, but escrow
      distribution stays honest and holders are capped at par: the gain
      beyond entitlement is the hedge provider's leg, ``max(0, 2fS - S)``.
    * ``pair_collusion_external`` -- 5 guards + a colluding (or Sybil)
      user/hedge pair spend a vault arbitrarily. The 2C was the pair's
      own money; the external loss is the token sold at par, ``S``.
      Counting 2C here would double-count the coalition's own capital.
    """
    if supply_cents < 0 or price_factor < 0:
        raise ValueError("negative supply or price factor")
    if not (0 <= reachable_fraction <= 1):
        raise ValueError("reachable_fraction must be in [0, 1]")
    s = Fraction(supply_cents)
    vault = (2 * price_factor + buffer_fraction * price_factor) * s
    if scenario == "escrow_only":
        gain = min(s, vault)
    elif scenario == "false_floor_then_escrow":
        gain = vault
    elif scenario == "false_attestation_redirection":
        gain = max(Fraction(0), vault - s)
    elif scenario == "pair_collusion_external":
        gain = s
    else:
        raise ValueError(f"unknown scenario {scenario!r}; one of {SCENARIOS}")
    return _ceil_frac(gain * reachable_fraction)


def required_stake_per_judge_cents(
    supply_cents: int,
    n: int = 7,
    t: int = 5,
    safety_factor: Fraction = EXAMPLE_SAFETY_FACTOR,
    scenario: str = "false_floor_then_escrow",
    price_factor: Fraction = Fraction(1),
    reachable_fraction: Fraction = Fraction(1),
    buffer_fraction: Fraction = Fraction(0),
) -> int:
    """Smallest equal per-judge stake with ``t * stake >= gain * safety``.

    Only the ``t`` thieves' stakes can be slashed; the honest ``n - t``
    keep theirs, so redundancy is paid for, not free: total stake is
    ``n/t`` times the coalition requirement. ``safety_factor = 1`` is
    break-even, not deterrence (theft also has option value, bribes, and
    a falling stake asset); deterrence needs a factor above 1.
    """
    if not (0 < t <= n):
        raise ValueError("need 0 < t <= n")
    gain = coalition_gain_cents(
        supply_cents, scenario, price_factor, reachable_fraction, buffer_fraction
    )
    return _ceil_frac(Fraction(gain) * safety_factor / t)


def total_stake_cents(supply_cents: int, n: int = 7, **kw) -> int:
    return n * required_stake_per_judge_cents(supply_cents, n=n, **kw)


def supply_cap_cents(
    stake_per_judge_cents: int,
    t: int = 5,
    safety_factor: Fraction = EXAMPLE_SAFETY_FACTOR,
    gain_multiple: Fraction = Fraction(2),
) -> int:
    """Inverse view: a posted stake *is* a supply cap.

    With gain = ``gain_multiple * supply`` (2 in the sizing scenario at
    entry price), supply may not exceed ``t * stake / (safety * multiple)``.
    Growing SATD therefore means judges posting more capital first, or
    the security claim quietly becoming false. There is no third option.
    """
    return int(Fraction(t * stake_per_judge_cents) / (safety_factor * gain_multiple))


def equivocation_assessment(supply_cents: int, **kw) -> dict:
    """What equivocation-only slashing can and cannot buy.

    One judge double-signing, alone, steals nothing: the leaf needs five
    guards and the attestation needs a threshold. So the isolated gain is
    0 and any stake "deters" it -- a true and useless statement. The
    economically real quantities are:

    * the *pivotal* judge: the fifth signer can be bribed up to the whole
      coalition gain, so a bribe-proof equivocation stake is as large as
      the theft stake, not smaller;
    * the loophole: a coalition that signs the false statement *once*
      never equivocates. Equivocation slashing catches sloppy or
      double-dealing judges; it does not, by itself, price theft.
    """
    gain = coalition_gain_cents(supply_cents, **kw)
    return {
        "isolated_single_judge_gain_cents": 0,
        "pivotal_judge_bribe_bound_cents": gain,
        "catches_single_false_statement": False,
        "catches_theft_spend": False,
    }


# --------------------------------------------------------------------------
# Capital locked per $1 of SATD, by architecture
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class CapitalBreakdown:
    architecture: str
    vault_collateral: Fraction  # per $1 of SATD
    stake_or_bond: Fraction  # per $1 of SATD
    who_can_steal: str
    slashing: str

    @property
    def total(self) -> Fraction:
        return self.vault_collateral + self.stake_or_bond


def capital_per_dollar(
    architecture: str,
    n: int = 7,
    t: int = 5,
    safety_factor: Fraction = EXAMPLE_SAFETY_FACTOR,
    price_factor: Fraction = Fraction(1),
    reachable_fraction: Fraction = Fraction(1),
    bond_ratio: Fraction = EXAMPLE_BOND_RATIO,
    collateral_multiple: Fraction = Fraction(2),
    scenario: str = "false_floor_then_escrow",
) -> CapitalBreakdown:
    """Dollars locked per $1 of SATD. Supply-independent, and that is the
    point: shared stake does not amortize away, because the gain it must
    exceed grows with the supply it secures.

    ``collateral_multiple`` defaults to 2 (the SATD vault: user C + hedge
    provider C) in every architecture, so the comparison is of custody
    and judging, not of different stablecoins. Passing 1 models a plain
    100%-backed custodial token, which is a different product with no
    hedge leg and no buffer -- labelled, never silently substituted.
    """
    # Gain per $1 of supply, exact.
    gain = Fraction(
        coalition_gain_cents(
            10**12, scenario, price_factor, reachable_fraction
        ),
        10**12,
    )
    judge_stake_total = Fraction(n, t) * gain * safety_factor
    if architecture == "guarded_unbonded":
        return CapitalBreakdown(
            architecture, collateral_multiple, Fraction(0),
            "5 guards (escrow, and whole vaults via a false floor "
            "attestation); reputation and law are the only bond",
            "none: no stake exists",
        )
    if architecture == "native_bonded_judges":
        return CapitalBreakdown(
            architecture, collateral_multiple, judge_stake_total,
            "5 guards, if they accept losing stake that can actually "
            "be taken from them",
            "equivocation self-proving (key extraction); theft and a "
            "single false price are NOT script-decidable on Bitcoin "
            "today, so that part needs a judge of the judges",
        )
    if architecture == "custodial_wrapped":
        return CapitalBreakdown(
            architecture, collateral_multiple, Fraction(0),
            "the custodian, alone, with one key set and no threshold",
            "none: holders are unsecured creditors of a promise",
        )
    if architecture == "bonded_custodian_wrapped":
        # Custody can be sharded: each custodian bonds only its own shard,
        # so total bond is ratio x custody with no n/t redundancy tax.
        # A threshold set where every member bonds the whole pot would pay
        # the tax again; sharding is the bonded bridge's one real edge.
        return CapitalBreakdown(
            architecture, collateral_multiple,
            bond_ratio * collateral_multiple,
            "a custodian, for its shard only, against its bond",
            "automatic on objective proof, if the contract can verify "
            "the Bitcoin spend (SPV/zero-knowledge) and the bond asset "
            "holds its value until the proof lands",
        )
    if architecture == "hybrid_tribunal":
        return CapitalBreakdown(
            architecture, collateral_multiple, judge_stake_total,
            "5 guards, against stake held on the contract chain",
            "automatic for objective evidence (unauthorized spend via "
            "SPV/zero-knowledge proof, equivocation); 'the price was "
            "false' still needs a price source the tribunal trusts",
        )
    raise ValueError(f"unknown architecture {architecture!r}")


ARCHITECTURES = (
    "guarded_unbonded",
    "native_bonded_judges",
    "custodial_wrapped",
    "bonded_custodian_wrapped",
    "hybrid_tribunal",
)


# --------------------------------------------------------------------------
# Who pays
# --------------------------------------------------------------------------


def annual_stake_fee_fraction(
    stake_per_dollar: Fraction,
    cost_of_capital: Fraction = EXAMPLE_COST_OF_CAPITAL,
    yield_on_stake: Fraction = Fraction(0),
) -> Fraction:
    """Yearly fee, as a fraction of supply, that users must pay so judges
    break even on locked capital. Judges are not charities: the cost of
    capital, minus whatever the stake asset itself earns (a staked,
    yield-bearing bond asset is the honest version of this lever), lands
    on holders as a stability fee, on minters, or on a subsidy. Vault
    collateral has its own cost (the hedge provider is already paid a
    stability fee in the simulated system) and is not double-counted here.
    """
    net = cost_of_capital - yield_on_stake
    if net < 0:
        raise ValueError("yield above cost of capital is a claim, not a parameter")
    return stake_per_dollar * net


def max_net_cost_of_capital(fee_budget: Fraction, stake_per_dollar: Fraction) -> Fraction:
    """How cheap capital must be for the stake to fit a fee budget.

    EXAMPLE: a 1%/yr budget and 4.2x stake need net cost of capital under
    0.24%/yr. Nobody locks 4.2x a stablecoin's supply for that, which is
    the whole problem in one line.
    """
    if stake_per_dollar <= 0:
        raise ValueError("no stake, no constraint")
    return fee_budget / stake_per_dollar


def sensitivity_table(
    architecture: str = "hybrid_tribunal",
    safety_factors=(Fraction(1), Fraction(5, 4), Fraction(3, 2), Fraction(2)),
    costs_of_capital=(Fraction(2, 100), Fraction(5, 100), Fraction(10, 100)),
) -> list[dict]:
    """Stake per $1 and yearly fee (% of supply) across labelled examples."""
    rows = []
    for sf in safety_factors:
        cap = capital_per_dollar(architecture, safety_factor=sf)
        row = {"safety_factor": sf, "stake_per_dollar": cap.stake_or_bond,
               "total_per_dollar": cap.total}
        for coc in costs_of_capital:
            row[f"fee_at_{int(coc * 100)}pct"] = annual_stake_fee_fraction(
                cap.stake_or_bond, coc
            )
        rows.append(row)
    return rows


# --------------------------------------------------------------------------
# Bitcoin price falls: what happens to coverage, precisely
# --------------------------------------------------------------------------


def coverage_within_cycle(
    initial_coverage: Fraction,
    btc_price_factor: Fraction,
    stake_asset_factor: Fraction | None = None,
) -> Fraction:
    """Coverage (slashable stake / gain) inside one vault cycle.

    Bitcoin stake against a bitcoin vault is price-invariant within the
    cycle: both sides are fixed satoshi quantities, so a crash shrinks
    the prize and the punishment together. The common claim "the stake
    falls exactly when it is needed" is false in this window. A stake in
    another asset is not invariant: coverage scales with
    ``stake_asset_factor / btc_price_factor`` -- it improves if bitcoin
    falls alone and worsens if the stake asset falls harder, which in a
    general crypto crash is the case to fear, not to assume away.
    """
    if stake_asset_factor is None:  # stake is bitcoin
        return initial_coverage
    return initial_coverage * stake_asset_factor / btc_price_factor


def coverage_after_reroll(
    initial_coverage: Fraction, stake_asset_factor: Fraction
) -> Fraction:
    """Coverage after vaults re-roll at the new price, supply in dollars
    unchanged and stake not topped up.

    This is where the crash bites. The liability is dollars: after a 50%
    fall, new vaults lock twice the satoshis for the same supply, while a
    fixed bitcoin stake is worth half the dollars. Coverage scales with
    the stake asset's dollar factor (for bitcoin stake, the bitcoin
    price factor itself). Consequences, one of which must be chosen:
    judges top up in a crash (procyclical, exactly when capital is
    scarce), supply is capped in satoshis so the dollar cap floats down
    with the price, or the security claim decays silently. The second is
    the only one that needs nobody's heroism.
    """
    return initial_coverage * stake_asset_factor


def btc_denominated_vault_cap_sats(
    stake_per_judge_sats: int, t: int = 5,
    safety_factor: Fraction = EXAMPLE_SAFETY_FACTOR,
) -> int:
    """Most satoshis that may sit in vaults+escrow for a posted bitcoin
    stake: ``t * stake / safety``. Denominating the cap in satoshis makes
    coverage price-invariant across rolls too, at the declared price
    that the dollar supply cap falls when bitcoin falls."""
    return int(Fraction(t * stake_per_judge_sats) / safety_factor)


def stake_for_capped_exposure_cents(
    exposure_cap_cents: int, t: int = 5,
    safety_factor: Fraction = EXAMPLE_SAFETY_FACTOR,
) -> int:
    """Per-judge stake if what one epoch's coalition can reach is really
    capped (rotating epoch keys, per-epoch vault caps, escrow distributed
    promptly, unbonding longer than detection). This is the only lever
    that shrinks stake without shrinking the claim -- and every word of
    the condition is load-bearing. A cap the coalition can route around
    by attesting early is not a cap."""
    return _ceil_frac(Fraction(exposure_cap_cents) * safety_factor / t)


WHO_CAN_STEAL = [
    # (coalition, guarded v2 unbonded, bonded judges, custodial wrapped,
    #  bonded-custodian wrapped)
    ("user + hedge provider", "no (Core rejected it in regtest)",
     "no", "n/a: they do not hold the bitcoin", "no"),
    ("pair + 4 guards", "no (leaf needs 5)", "no", "n/a", "n/a"),
    ("5 guards, honest prices", "escrow proceeds only (<= par)",
     "escrow, against 5 stakes", "n/a", "n/a"),
    ("5 guards = oracle set, false floor",
     "whole vaults, via the escrow they custody",
     "whole vaults, against 5 stakes; the sizing case",
     "n/a", "n/a"),
    ("one custodian", "no such party", "no such party",
     "everything it custodies, alone, no recourse",
     "its shard, against its bond; holders compensated first"),
    ("contract-chain sequencer / validators",
     "no such party", "no such party (native) / can delay evidence (hybrid)",
     "can censor the token, not take the bitcoin",
     "can delay evidence and redemption; unbonding delay must "
     "outlast censorship"),
    ("1 judge equivocating", "nothing alone",
     "nothing alone; slashable, and that is all it proves",
     "n/a", "n/a"),
]


if __name__ == "__main__":  # labelled example, printed, never a market claim
    s = EXAMPLE_SUPPLY_CENTS
    per = required_stake_per_judge_cents(s)
    print(f"EXAMPLE supply ${s/100:,.0f}, safety 1.5, price at entry, "
          f"all supply reachable")
    print(f"  gain (false floor + escrow): "
          f"${coalition_gain_cents(s)/100:,.0f}")
    print(f"  stake per judge: ${per/100:,.0f}   seven judges: "
          f"${total_stake_cents(s)/100:,.0f}")
    for name in ARCHITECTURES:
        c = capital_per_dollar(name)
        fee = annual_stake_fee_fraction(c.stake_or_bond)
        print(f"  {name:28s} locked/$1 = {float(c.total):.2f} "
              f"(vault {float(c.vault_collateral):.2f} + stake "
              f"{float(c.stake_or_bond):.2f}); stake fee at EXAMPLE "
              f"5%/yr = {float(fee)*100:.1f}% of supply/yr")

"""Security is the product: full-coverage issuance gate for SATD.

The owner's rule, made executable: **no SATD is born without full
coverage of what a stealing coalition can actually reach.**  Posted
stake is not a marketing ratio next to the supply; it *is* the supply
cap.  When guarantee is missing, issuance stops -- it does not borrow
credibility from an epoch label, a future top-up, or a hoped-for price.

This module is a reusable accounting gate and adversarial arithmetic,
in integer satoshis / integer cents / ``Fraction`` ratios.  It is a
simulation of rules.  No real money, no mainnet, no market price is
invented (a price enters only as a caller-supplied, labelled EXAMPLE
input when converting the satoshi cap into cents).

The limit that no gate can remove, stated before any number
-------------------------------------------------------------
Slashing a *theft* on pure Bitcoin is still not automatic.  Bitcoin
script cannot see the theft transaction, a false price signed once,
or who controls a compensation script (see
``prototype/remediation/BONDED_JUDGES.md``).  The Bitcoin-native bond
proves permissionless punishment of *equivocation* only.  Therefore:

* this gate proves a *refusal* property -- uncovered supply is never
  admitted by a system that routes mint/roll through it -- and a
  *sizing* property -- the adjudicated thieves' stake is at least the
  safety margin times everything they could reach;
* the theft rehearsal below takes "a tribunal / fraud-proof layer
  adjudicated this theft and can take the stake" as an explicit input.
  A coverage gate does not create that tribunal.  If nobody can take
  the stake, coverage is a number, not compensation;
* the gate's inputs are facts its caller must verify, not facts it
  observes: there is no Bitcoin verifier here, so "this vault locked
  X satoshis", "escrow was distributed" and any price used to convert
  cents arrive as numbers.  Production must admit the *actual* vault
  satoshis (``mint_sats``) and treat ``mint_cents`` as only as honest
  as its price input.  Counting the whole vault, fees and anchor
  included, is the conservative side of that line;
* equally, the gate only binds issuance paths actually routed through
  it.  It is deliberately not wired into ``wrapped.BondedWrapped``:
  that simulation is a per-custodian, cent-denominated wrapped token
  with its own bond-ratio refusal, and forcing a judge-set satoshi
  gate into it would blur two different custody models.  Wiring this
  gate into the real SATD mint/roll path is integration work, named
  as such, not claimed here.

The central adversarial result: epoch caps with the same judges
------------------------------------------------------------------
A cap per epoch/cohort, with the *same* judge set, does not reduce
what a patient coalition can reach, and this gate refuses to count
it.  All cohorts' vaults are live at the same time (that is what
"supply" means); pre-signed CETs cannot be halted; an attestation can
be released early; and even *granting* CET locktimes that unlock one
cohort at a time, guarded vault v2 has no independent exit -- any new
vault spend needs guard signatures, the pre-signed refund pays the
guarded escrow, and the long CLTV fallback pays the original user,
not the holders.  So the coalition steals cohort one, is detected,
is slashed -- and the remaining vaults are still there, now with no
deterrence at all, waiting for their locktimes.  Reachable is the
sum over live cohorts.  The claimed 1/7 exposure compares stake for
one cohort against supply that counts seven live cohorts; the error
is in the denominator.

What would actually reduce reachable, each condition load-bearing:

1. **Disjoint judge sets per shard** -- blast radius falls to one
   shard.  Total capital does not: every live shard needs its own
   full stake, and the sum over shards is the stake for the whole.
   Partitioning a sum does not shrink it.
2. **An enforceable independent exit** (holders can leave, without
   the guards and not through their escrow, after detection and
   before the next cohort unlocks).  Then -- and only then -- a
   locktimed cohort cap is real.  v2 does not have this exit; adding
   a pair-only CLTV leaf would reintroduce pair theft, and a second
   guard set is a second coalition needing its own stake.  Modelled
   here as a conditional, never counted by the gate.
3. **Non-overlapping live supply** -- one cohort live at a time,
   settled, distributed and past its challenge window before the
   stake is reused.  Honest, and no saving: supply live at any
   moment is capped by the same stake, so stake per dollar is
   unchanged.  Stake reuse over time is fine; stake reuse over
   simultaneously live pots is the uncovered claim itself.
4. **A higher threshold ratio** (``t/n`` closer to 1) -- the one
   plain engineering saving found.  Only the ``t`` thieves can be
   slashed, so total stake pays an ``n/t`` redundancy tax: 7/5 for
   v2, 15/13 for the profile chosen below.  The price is liveness
   and coordination, stated per design point, not hidden.
5. **Yield-bearing stake** -- lowers the yearly fee, never the
   capital, and never for free: yield is payment for somebody's
   risk (lending, restaking, an issuer who can freeze, or a stake
   asset that can fall against bitcoin exactly in a crash).  Shown
   only as a labelled EXAMPLE beside the no-yield number.

And what does not work, although it looks as if it should:

* **Separating oracle from guards.**  At entry price the escrow leg
  is par, so separation looks like a halving.  In satoshis, across
  price states, it is not: in a crash the holder leg *is* the whole
  vault (``min(2C, M/p) = 2C`` at or below half the entry price), so
  guards still custody 2C; and a false-floor oracle coalition that
  also holds the tokens gains up to 15C/8 of excess at the grid's
  8.0x clamp.  Two sets, each needing near-full stake, cost *more*
  than one combined set -- before counting that a dollar cap on
  escrow holds only at the settlement instant, since guards who
  control distribution can simply wait for the price to rise.  (If
  honest guards instead police the attested price and refuse the
  excess, the guards have become the oracle: the trust moved, it did
  not vanish, and their pot is the combined one again.)
* **Epoch/cohort caps, staggered maturities, faster rolling** --
  above.  Rolling faster also cannot creep past the cap here: every
  roll is re-checked atomically against all live exposure.
* **Lowering the safety margin** is a policy choice about bribes,
  external profit (shorting the token), fees and the probability
  that slashing actually lands -- not an engineering saving.  The
  comparison keeps 1.5 in every row so no row wins by quietly
  claiming less security.
* **A single bonded custodian per shard** removes the redundancy
  tax by removing the threshold.  Cheaper, and a different, weaker
  product; included in the table only so the price of the threshold
  is visible.

Denomination: satoshis first
-----------------------------
Vaults, escrow and bitcoin stake are fixed satoshi quantities, so
coverage in satoshis is price-invariant -- a crash shrinks the prize
and the punishment together, and victims can be made whole in the
asset that was stolen.  The dollar supply cap is derived, and it
falls when bitcoin falls: after a 50% fall the same dollar supply
needs twice the satoshis of vault, so the gate admits half the
dollars.  No judge has to top up heroically in a crash; the product
simply gets smaller in dollars, declared in advance.  Deterrence and
compensation stay distinct: stake >= margin x reachable deters a
rational coalition *if* slashing is certain enough, and stake >=
reachable is what makes full compensation in satoshis arithmetically
possible after an irrational, coerced or externally bribed theft.
"""

from dataclasses import dataclass, field
from fractions import Fraction

SATS_PER_BTC = 100_000_000

# Labelled EXAMPLE parameters.  None is a market observation.
EXAMPLE_SAFETY_FACTOR = Fraction(3, 2)     # thieves' stake = 1.5x reachable
EXAMPLE_COST_OF_CAPITAL = Fraction(5, 100)  # 5%/yr
EXAMPLE_YIELD_ON_STAKE = Fraction(3, 100)   # 3%/yr, risk-bearing, see docstring
EXAMPLE_PRICE_CENTS_PER_BTC = 10_000_000    # round $100,000, for conversion only
COLLATERAL_MULTIPLE = Fraction(2)           # vault locks 2C per $1 at entry (v2)
GRID_CLAMP_FACTOR = Fraction(8)             # v2 grid pays the 8.0x split above 8x

# The chosen profile: same two-dead-guard liveness as 5-of-7 v2, a
# smaller redundancy tax, disjoint shards.  9-of-10 is cheaper and
# tolerates one dead guard; the frontier is in design_comparison().
PROFILE_N = 15
PROFILE_T = 13


class Refused(Exception):
    """The security rule said no.  The message says which rule."""


def _ceil(x: Fraction) -> int:
    return -(-x.numerator // x.denominator)


def _floor(x: Fraction) -> int:
    return x.numerator // x.denominator


# --------------------------------------------------------------------------
# Reachable value, in satoshis, across price states
#
# C = one side's collateral in satoshis (supply at entry); the vault
# holds 2C.  price_factor f = true price / entry price.  Amounts are
# Fractions of a satoshi only where a price state forces a ratio; the
# gate itself admits integer satoshis and rounds against the issuer.
# --------------------------------------------------------------------------


def holder_leg_sats(c_sats: int, price_factor: Fraction) -> Fraction:
    """v2 payout rule ``min(2C, M/p)``: at entry C, at or below half
    the entry price the whole 2C, at the 8.0x grid clamp C/8.  This
    one function is why "escrow is only par" is a snapshot, not a cap:
    the leg guards custody grows in satoshis exactly as price falls."""
    if c_sats < 0 or price_factor <= 0:
        raise ValueError("need C >= 0 and a positive price factor")
    f = min(price_factor, GRID_CLAMP_FACTOR)  # above 8x, the 8.0x split
    return min(Fraction(2 * c_sats), Fraction(c_sats) / f)


def reachable_sats(c_sats: int, coalition: str,
                   price_factor: Fraction = Fraction(1)) -> Fraction:
    """What one coalition can take from one vault, in satoshis.

    * ``combined`` -- guards are the oracle set (v2): attest the
      floor, the whole vault pays their escrow, take it.  2C in every
      price state; this is the gate's sizing case.
    * ``guards_only`` -- separated duties, honest price: the escrow
      leg, ``holder_leg_sats``.  C at entry, 2C in a crash.
    * ``oracle_and_holders`` -- separated duties, false floor, the
      oracle coalition also holds (or bribes) the tokens: the excess
      over honest entitlement, ``2C - holder_leg``.  C at entry,
      15C/8 at the 8.0x clamp, 0 in a deep crash (nothing to add).
    """
    if coalition == "combined":
        return Fraction(2 * c_sats)
    if coalition == "guards_only":
        return holder_leg_sats(c_sats, price_factor)
    if coalition == "oracle_and_holders":
        return 2 * c_sats - holder_leg_sats(c_sats, price_factor)
    raise ValueError(f"unknown coalition {coalition!r}")


def worst_state_reachable_sats(c_sats: int, coalition: str) -> Fraction:
    """Maximum over price states.  Stake is posted before the state is
    known, so this -- not the entry-price snapshot -- is what full
    coverage must cover.  Guards 2C (crash), oracle 15C/8 (8.0x
    clamp), combined 2C: separation creates two near-full pots."""
    states = (Fraction(1, 4), Fraction(1, 2), Fraction(1),
              Fraction(2), GRID_CLAMP_FACTOR, Fraction(64))
    return max(reachable_sats(c_sats, coalition, f) for f in states)


def patient_coalition_reachable_sats(
    cohort_exposures_sats,
    disjoint_judge_sets: bool = False,
    cet_locktimes: bool = False,
    independent_exit_enforceable: bool = False,
    detection_before_next_unlock: bool = False,
) -> int:
    """Reachable by one coalition across live cohorts/shards.

    Same judges: the sum, locktimes or not.  Locktimes only schedule
    the thefts; without an exit the guards do not control, detection
    and slashing after cohort one leave the rest undeterred, not safe.
    A cohort cap becomes real only with *both* an enforceable
    independent exit and detection before the next cohort unlocks
    (one cohort unlocking at a time is then also assumed, and said).
    Disjoint sets: one coalition reaches one shard -- the largest --
    while total stake still sums over shards (see
    ``partition_stake_sats``).  v2 today is the first branch, and the
    gate below has no switch to pretend otherwise.
    """
    cohorts = tuple(cohort_exposures_sats)
    if any(c < 0 for c in cohorts):
        raise ValueError("negative exposure")
    if not cohorts:
        return 0
    if disjoint_judge_sets:
        return max(cohorts)
    if (cet_locktimes and independent_exit_enforceable
            and detection_before_next_unlock):
        return max(cohorts)
    return sum(cohorts)


def required_coalition_stake_sats(reachable: int,
                                  safety: Fraction = EXAMPLE_SAFETY_FACTOR) -> int:
    """Thieves' slashable stake for full coverage with margin.
    Ceiling: rounding never flatters the issuer."""
    return _ceil(Fraction(reachable) * safety)


def partition_stake_sats(exposures_sats, n: int, t: int,
                         safety: Fraction = EXAMPLE_SAFETY_FACTOR) -> Fraction:
    """Total stake (all judges, all shards) for a partition of live
    exposure into disjoint shards.  Exact Fraction so the identity is
    visible: at fixed n/t it equals the unpartitioned stake, for every
    partition.  Shards buy blast radius, not capital."""
    if not (0 < t <= n):
        raise ValueError("need 0 < t <= n")
    return sum(Fraction(n, t) * safety * e for e in exposures_sats)


# --------------------------------------------------------------------------
# Design points: the final numbers, every hypothesis on the row
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class DesignPoint:
    name: str
    n: int
    t: int
    safety: Fraction
    reachable_per_dollar: Fraction  # satoshi pots, in entry dollars per $1
    stake_per_dollar: Fraction
    accepted: bool                  # counted by the gate / recommended?
    note: str

    @property
    def total_locked_per_dollar(self) -> Fraction:
        return COLLATERAL_MULTIPLE + self.stake_per_dollar

    @property
    def tolerates_dead(self) -> int:
        return self.n - self.t

    def annual_fee(self, cost_of_capital: Fraction = EXAMPLE_COST_OF_CAPITAL,
                   yield_on_stake: Fraction = Fraction(0)) -> Fraction:
        """Yearly stake fee as a fraction of supply.  Yield above the
        cost of capital is a claim, not a parameter."""
        net = cost_of_capital - yield_on_stake
        if net < 0:
            raise ValueError("yield above cost of capital")
        return self.stake_per_dollar * net


def _point(name, n, t, reachable, accepted, note,
           safety=EXAMPLE_SAFETY_FACTOR) -> DesignPoint:
    return DesignPoint(name, n, t, safety, reachable,
                       Fraction(n, t) * safety * reachable, accepted, note)


def design_comparison() -> list[DesignPoint]:
    """All rows: safety 1.5, vault 2C, full coverage of the worst
    price state, stake fee at EXAMPLE 5%/yr cost of capital, with
    EXAMPLE 3%/yr risk-bearing yield shown separately by callers.

    ``reachable_per_dollar`` is satoshi pots measured in entry
    dollars (C = $1 per $1 of supply); for separated duties it is the
    sum of the two sets' worst-state pots, because both stakes must
    be posted before the price state is known."""
    c = 1  # one unit of C
    combined = worst_state_reachable_sats(c, "combined")            # 2
    separated = (worst_state_reachable_sats(c, "guards_only")
                 + worst_state_reachable_sats(c, "oracle_and_holders"))  # 31/8
    return [
        _point("naive_combined_5_of_7", 7, 5, combined, True,
               "v2 as designed, fully covered: the honest starting price"),
        _point("epoch_cap_same_judges_claimed_1_of_7", 7, 5,
               combined / 7, False,
               "REFUSED: patient coalition reaches every live cohort; "
               "the gate counts the sum, so this row's stake covers "
               "one seventh of the supply it claims"),
        _point("separated_oracle_and_guards_5_of_7_each", 7, 5,
               separated, False,
               "worse, not better: guards 2C in a crash plus oracle "
               "15C/8 at the clamp, two sets to stake (n/t shown per set)"),
        _point("disjoint_shards_5_of_7", 7, 5, combined, True,
               "blast radius one shard; total capital identical to naive"),
        _point("profile_9_of_10_disjoint", 10, 9, combined, True,
               "cheaper tax, tolerates 1 dead guard: two dead and "
               "escrow waits for the CLTV fallback"),
        _point("profile_13_of_15_disjoint", PROFILE_N, PROFILE_T,
               combined, True,
               "CHOSEN: tolerates 2 dead guards like v2, tax 15/13 "
               "instead of 7/5; price is 15 coordinators, 603 CETs "
               "signed by 15, and a larger escrow/CET witness"),
        _point("profile_18_of_20_disjoint", 20, 18, combined, True,
               "same tax as 9-of-10 with 2-dead liveness; coordination "
               "and witness size keep growing for diminishing tax"),
        _point("single_bonded_custodian_per_shard", 1, 1, combined, False,
               "no redundancy tax because no threshold: one party can "
               "take its shard; contrast only, not this product"),
    ]


def stake_floor_per_dollar(safety: Fraction = EXAMPLE_SAFETY_FACTOR,
                           reachable: Fraction = Fraction(2)) -> Fraction:
    """The floor no threshold engineering crosses.  Tolerating a fixed
    number of dead guards, ``n/t`` falls toward 1 as ``n`` grows --
    13-of-15, 18-of-20, 48-of-50 -- so there is no finite "best", only
    an operational cap on coordination and witness size, and the
    limit is ``safety x reachable``: $3.00 of stake per $1 at margin
    1.5, a 15.0%/yr fee at the EXAMPLE 5% cost of capital, 6.0% with
    the EXAMPLE 3% risk-bearing yield.  Full coverage of a 2C vault
    cannot be made cheap by adding judges; it can only be made
    honest, and then priced."""
    return safety * reachable


def chosen_profile() -> DesignPoint:
    return next(p for p in design_comparison()
                if p.name == "profile_13_of_15_disjoint")


# --------------------------------------------------------------------------
# The gate
# --------------------------------------------------------------------------


@dataclass
class Vault:
    vault_id: str
    exposure_sats: int      # reachable satoshis: whole vault, then escrow
    supply_cents: int
    epoch: int              # cohort label; never a coverage boundary
    state: str = "vault"    # vault -> escrow -> (distributed: removed)


@dataclass
class Incident:
    """One adjudicated theft and its compensation, in satoshis.

    ``reserve_sats`` is the part of the slashed stake kept, not burned
    and not paid out as a windfall, because the thieves still hold
    keys to the shard's remaining vaults: deterrence is gone, so
    compensation for everything still reachable must already be in
    hand.  Stake at 1.5x reachable makes that arithmetic close with
    margin; at exactly 1.0x it would close with nothing for fees."""
    shard_id: str
    thieves: tuple
    stolen_sats: int
    paid_sats: dict
    reserve_sats: int


@dataclass
class Shard:
    shard_id: str
    stakes_sats: dict       # judge -> posted stake, satoshis
    t: int
    guarantee_through_epoch: int
    vaults: dict = field(default_factory=dict)
    frozen: bool = False
    compensation_reserve_sats: int = 0
    slashed_judges: set = field(default_factory=set)

    @property
    def n(self) -> int:
        return len(self.stakes_sats)

    @property
    def live_exposure_sats(self) -> int:
        # Every live vault and undistributed escrow, every epoch label:
        # the patient coalition does not respect cohorts, so neither
        # does the sum.
        return sum(v.exposure_sats for v in self.vaults.values())

    @property
    def live_supply_cents(self) -> int:
        return sum(v.supply_cents for v in self.vaults.values())


class SecurityGate:
    """Full-coverage issuance gate over disjoint, bonded shards.

    Rules, all refusals rather than warnings:

    * a judge belongs to at most one shard (disjointness is enforced,
      not asserted -- shared judges would rejoin the blast radius);
    * mint/roll only while ``cheapest-t stake >= safety x all live
      exposure of the shard`` after the operation, in satoshis;
    * exposure leaves the sum only when escrow is distributed --
      settlement moves the pot from vault to guarded escrow, it does
      not free the stake;
    * an epoch does not turn, and a vault does not roll into an epoch,
      beyond the guarantee actually renewed for that shard;
    * stake cannot be withdrawn out from under live exposure;
    * one adjudicated theft halts *all* new issuance and freezes the
      affected shard; compensation is paid in full from the thieves'
      stake and the remainder is reserved for what they can still
      reach.  There is no resume method: reconstitution after a
      theft is a new system with new judges, not a flag flip.
    """

    def __init__(self, safety_factor: Fraction = EXAMPLE_SAFETY_FACTOR,
                 challenge_epochs: int = 1):
        if safety_factor < 1:
            raise ValueError("safety below 1 is not full coverage")
        self.safety = safety_factor
        self.challenge_epochs = challenge_epochs
        self.current_epoch = 0
        self.shards: dict[str, Shard] = {}
        self.incidents: list[Incident] = []
        self.issuance_halted = False
        self.compensated_sats: dict[str, int] = {}

    # -- shards and guarantee -------------------------------------------

    def register_shard(self, shard_id: str, stakes_sats: dict, t: int,
                       guarantee_through_epoch: int) -> Shard:
        if shard_id in self.shards:
            raise Refused("shard already registered")
        if not (0 < t <= len(stakes_sats)):
            raise Refused("need 0 < t <= n")
        if any(s <= 0 for s in stakes_sats.values()):
            raise Refused("every judge posts stake: no empty seats")
        taken = {j for s in self.shards.values() for j in s.stakes_sats}
        shared = taken & set(stakes_sats)
        if shared:
            raise Refused(
                f"judges {sorted(shared)} already guard another shard: "
                "disjoint means disjoint, or the blast radius rejoins")
        shard = Shard(shard_id, dict(stakes_sats), t,
                      guarantee_through_epoch)
        self.shards[shard_id] = shard
        return shard

    def coalition_stake_sats(self, shard_id: str) -> int:
        """Slashable stake of the cheapest ``t`` judges: the coalition
        with least to lose is the one that sizes the cap."""
        s = self.shards[shard_id]
        return sum(sorted(s.stakes_sats.values())[: s.t])

    def exposure_cap_sats(self, shard_id: str) -> int:
        """Most reachable satoshis the posted stake fully covers with
        margin.  Floor: the cap never rounds up into uncovered sats."""
        return _floor(Fraction(self.coalition_stake_sats(shard_id))
                      / self.safety)

    def supply_cap_cents(self, shard_id: str, price_cents_per_btc: int,
                         collateral_multiple: Fraction = COLLATERAL_MULTIPLE
                         ) -> int:
        """Dollar cap derived from the satoshi cap at a caller-supplied
        price.  Bitcoin halves, this halves: the product shrinks in
        dollars instead of demanding crash top-ups or decaying
        silently.  Floor, so the last cent is a covered cent."""
        if price_cents_per_btc <= 0:
            raise ValueError("price must be positive")
        vault_sats = self.exposure_cap_sats(shard_id)
        return _floor(Fraction(vault_sats * price_cents_per_btc,
                               SATS_PER_BTC) / collateral_multiple)

    def vault_sats_for_supply_cents(
            self, supply_cents: int, price_cents_per_btc: int,
            collateral_multiple: Fraction = COLLATERAL_MULTIPLE) -> int:
        """Reachable vault satoshis a dollar mint creates.  Ceiling:
        a fraction of a satoshi of exposure is exposure."""
        if supply_cents < 0 or price_cents_per_btc <= 0:
            raise ValueError("bad supply or price")
        return _ceil(Fraction(supply_cents * SATS_PER_BTC,
                              price_cents_per_btc) * collateral_multiple)

    def renew_guarantee(self, shard_id: str, through_epoch: int,
                        top_ups_sats: dict | None = None) -> None:
        """Renew (and optionally top up) before the epoch turns.
        Renewal is an act with stake behind it, not a calendar hope:
        top-ups land first, and a frozen shard cannot renew its way
        back into issuance."""
        s = self.shards[shard_id]
        if s.frozen:
            raise Refused("frozen shard: reconstitution, not renewal")
        for judge, sats in (top_ups_sats or {}).items():
            if judge not in s.stakes_sats or sats < 0:
                raise Refused("top-up from a stranger, or negative")
            s.stakes_sats[judge] += sats
        if through_epoch > s.guarantee_through_epoch:
            s.guarantee_through_epoch = through_epoch

    def withdraw_stake(self, shard_id: str, judge: str, sats: int) -> None:
        """No racing the gate: stake leaves only if everything live
        stays fully covered afterwards, and never from a frozen shard."""
        s = self.shards[shard_id]
        if s.frozen or sats <= 0 or sats > s.stakes_sats.get(judge, 0):
            raise Refused("bad withdrawal")
        s.stakes_sats[judge] -= sats
        if s.live_exposure_sats > self.exposure_cap_sats(shard_id):
            s.stakes_sats[judge] += sats
            raise Refused("withdrawal would uncover live supply")

    def advance_epoch(self, new_epoch: int) -> None:
        """The epoch does not turn on an expired guarantee.  A shard
        with live exposure must have renewed through the new epoch
        plus the challenge window, so evidence lands on money that
        is still there."""
        if new_epoch <= self.current_epoch:
            raise Refused("epochs do not run backwards")
        for s in self.shards.values():
            if s.live_exposure_sats and not s.frozen:
                need = new_epoch + self.challenge_epochs
                if s.guarantee_through_epoch < need:
                    raise Refused(
                        f"shard {s.shard_id}: guarantee through epoch "
                        f"{s.guarantee_through_epoch}, epoch {new_epoch} "
                        f"needs {need} with challenge window; renew first")
        self.current_epoch = new_epoch

    # -- issuance ---------------------------------------------------------

    def _check_issuable(self, s: Shard, epoch: int) -> None:
        if self.issuance_halted:
            raise Refused("issuance halted after theft: no new SATD")
        if s.frozen:
            raise Refused("shard frozen")
        if epoch < self.current_epoch:
            raise Refused("no minting into an epoch that already turned")
        if epoch + self.challenge_epochs > s.guarantee_through_epoch:
            raise Refused("vault would outlive the renewed guarantee")

    def mint_sats(self, shard_id: str, vault_id: str, vault_sats: int,
                  supply_cents: int = 0, epoch: int | None = None) -> Vault:
        """Admit one vault whose whole satoshi pot is reachable.

        The check is against *all* live exposure of the shard -- every
        cohort, vaults and undistributed escrow alike -- so splitting
        supply across epochs, vaults or rapid successive mints changes
        nothing.  Exact cap is admitted; one satoshi above is refused.
        """
        s = self.shards[shard_id]
        epoch = self.current_epoch if epoch is None else epoch
        self._check_issuable(s, epoch)
        if vault_id in s.vaults:
            raise Refused("vault already live")
        if vault_sats <= 0 or supply_cents < 0:
            raise Refused("empty mint")
        if s.live_exposure_sats + vault_sats > self.exposure_cap_sats(shard_id):
            raise Refused(
                "uncovered mint refused: stake is the supply cap, and "
                "missing guarantee stops issuance")
        vault = Vault(vault_id, vault_sats, supply_cents, epoch)
        s.vaults[vault_id] = vault
        return vault

    def mint_cents(self, shard_id: str, vault_id: str, supply_cents: int,
                   price_cents_per_btc: int,
                   epoch: int | None = None) -> Vault:
        """Dollar mint, converted to the satoshis it actually puts
        within reach and judged there.  One cent above the derived
        cap is refused for the same reason one satoshi is."""
        if supply_cents <= 0:
            raise Refused("empty mint")
        return self.mint_sats(
            shard_id, vault_id,
            self.vault_sats_for_supply_cents(supply_cents,
                                             price_cents_per_btc),
            supply_cents=supply_cents, epoch=epoch)

    def roll_vault(self, shard_id: str, vault_id: str, new_vault_sats: int,
                   new_supply_cents: int | None = None,
                   epoch: int | None = None) -> Vault:
        """Atomic roll, re-checked whole.  After a price fall the same
        dollars need more satoshis; if the stake does not cover the
        new pot beside everything else live, the roll is refused and
        the old vault stands -- fast or repeated rolling cannot creep
        the shard past its cap one plausible step at a time."""
        s = self.shards[shard_id]
        epoch = self.current_epoch if epoch is None else epoch
        self._check_issuable(s, epoch)
        old = s.vaults[vault_id]
        if old.state != "vault":
            raise Refused("only a live vault rolls; escrow distributes")
        if new_vault_sats <= 0:
            raise Refused("empty roll")
        others = s.live_exposure_sats - old.exposure_sats
        if others + new_vault_sats > self.exposure_cap_sats(shard_id):
            raise Refused("roll would uncover the shard: old vault stands")
        old.exposure_sats = new_vault_sats
        old.epoch = epoch
        if new_supply_cents is not None:
            old.supply_cents = new_supply_cents
        return old

    def settle_vault(self, shard_id: str, vault_id: str,
                     escrow_sats: int) -> Vault:
        """CET broadcast: the pot moves to guarded escrow and *stays*
        in the exposure sum.  An epoch ending frees no stake while
        guards still custody the proceeds."""
        s = self.shards[shard_id]
        v = s.vaults[vault_id]
        if v.state != "vault" or not (0 < escrow_sats <= v.exposure_sats):
            raise Refused("bad settlement")
        v.state = "escrow"
        v.exposure_sats = escrow_sats
        return v

    def distribute_escrow(self, shard_id: str, vault_id: str) -> None:
        """Holders paid; only now does exposure leave the sum and the
        stake become reusable.  A frozen shard's guards distribute
        nothing -- its wind-down is compensation, below."""
        s = self.shards[shard_id]
        if s.frozen:
            raise Refused("frozen shard: compromised guards pay nobody")
        if s.vaults[vault_id].state != "escrow":
            raise Refused("vault has not settled into escrow")
        del s.vaults[vault_id]

    # -- theft rehearsal ----------------------------------------------------

    def report_adjudicated_theft(self, shard_id: str, thieves,
                                 stolen_vault_ids,
                                 losses_sats: dict) -> Incident:
        """Rehearse a theft a tribunal has adjudicated (explicit input:
        pure Bitcoin cannot adjudicate it -- see module docstring).

        First theft in a shard: the ``t`` thieves' whole stake is
        taken, victims are paid their losses in full in satoshis, and
        the remainder is reserved for everything the same keys can
        still reach.  Later thefts in the frozen shard are paid from
        that reserve -- the patient coalition, post-slashing, is the
        case the margin exists for.  All new issuance halts; the shard
        freezes; disjoint shards keep their stake and their vaults,
        and mint nothing new either.
        """
        s = self.shards[shard_id]
        thieves = tuple(thieves)
        stolen_ids = tuple(stolen_vault_ids)
        if len(set(thieves)) != len(thieves) or len(thieves) < s.t:
            raise Refused("a theft needs at least t distinct judges")
        if not set(thieves) <= set(s.stakes_sats):
            raise Refused("thieves must be this shard's judges")
        if not stolen_ids or not set(stolen_ids) <= set(s.vaults):
            raise Refused("stolen vaults must be live in this shard")
        stolen = sum(s.vaults[v].exposure_sats for v in stolen_ids)
        if sum(losses_sats.values()) != stolen or any(
                x < 0 for x in losses_sats.values()):
            raise Refused("losses must account for exactly what was taken")

        if not s.frozen:
            taken_stake = sum(s.stakes_sats[j] for j in thieves)
            # Full coverage was the mint rule, so this cannot be short:
            # thieves >= cheapest t >= safety x all live exposure.
            assert taken_stake >= _ceil(
                Fraction(s.live_exposure_sats) * self.safety)
            for j in thieves:
                s.stakes_sats[j] = 0
                s.slashed_judges.add(j)
            s.compensation_reserve_sats += taken_stake
            s.frozen = True
        self.issuance_halted = True

        if s.compensation_reserve_sats < stolen:
            # Unreachable if every mint went through the gate; a refusal
            # here would mean the invariant was bypassed, and saying so
            # beats paying pro-rata and calling it full coverage.
            raise Refused("reserve short: coverage invariant was bypassed")
        s.compensation_reserve_sats -= stolen
        for v in stolen_ids:
            del s.vaults[v]
        for holder, sats in losses_sats.items():
            self.compensated_sats[holder] = (
                self.compensated_sats.get(holder, 0) + sats)
        incident = Incident(shard_id, thieves, stolen, dict(losses_sats),
                            s.compensation_reserve_sats)
        self.incidents.append(incident)
        return incident


if __name__ == "__main__":  # labelled EXAMPLE table, never a market claim
    print("Full coverage, safety 1.5, vault 2C; fee at EXAMPLE 5%/yr "
          "cost of capital, and with EXAMPLE 3%/yr risk-bearing yield")
    for p in design_comparison():
        print(f"  {p.name:42s} stake/$1 {float(p.stake_per_dollar):.4f}  "
              f"locked/$1 {float(p.total_locked_per_dollar):.4f}  "
              f"fee {float(p.annual_fee())*100:6.3f}%/yr  "
              f"with yield "
              f"{float(p.annual_fee(yield_on_stake=EXAMPLE_YIELD_ON_STAKE))*100:6.3f}%/yr"
              f"  {'accepted' if p.accepted else 'REFUSED/contrast'}")

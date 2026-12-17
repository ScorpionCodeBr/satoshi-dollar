"""Executable simulation of bonded custody and a hybrid tribunal.

SIMULATION, labelled as such everywhere it matters. This is not a chain,
not a contract, and not evidence that any network behaves this way. It
exists to make the *rules* executable and falsifiable in tests:

* a bond locked before custody or judging begins, coverage checked at
  mint / vault-registration time and refused when short;
* automatic slashing on objective proof only -- an unauthorized spend
  signed by the party's own key, or two different statements signed for
  one epoch -- with false accusations failing because the accuser cannot
  produce the signature;
* holders compensated first, pro-rata when the bond is smaller than the
  loss, no first-come race;
* honest withdrawal only after custody is returned and an unbonding
  delay has passed, so late evidence still lands on money;
* a small, declared penalty for silence, distinct from slashing;
* the unbonded custodial variant in the same model, so the contrast is
  code and not rhetoric: theft there means holders lose, full stop.

What the simulation stands in for, honestly:

* Signatures are HMACs under a key the registry also holds. That models
  "only the key holder could have produced this evidence" for test
  purposes and nothing more. The companion contract in ``contracts/``
  uses real ECDSA recovery; a production system must verify Bitcoin
  Schnorr signatures inside an SPV or zero-knowledge inclusion proof,
  which neither this file nor the contract implements.
* "Custodied value" arrives as a number. In reality somebody attests a
  bitcoin deposit and a price, coverage drifts as prices move, and
  re-checking it is an oracle problem (see economics.py). Here coverage
  is enforced at mint/registration and on explicit revaluation.
* The contract chain is assumed to include evidence transactions before
  the unbonding delay expires. Sequencer censorship, validator halts and
  challenge windows are real; the design answer is a delay measured in
  weeks, and chain_costs.py states the observed facts. A simulation
  cannot prove a network will be live.
* No real money, no mainnet, integer cents/units throughout.
"""

import hashlib
import hmac
from dataclasses import dataclass, field
from fractions import Fraction


class Refused(Exception):
    """A rule said no. The message says which rule."""


@dataclass
class Wallet:
    """A party's evidence key. Only the wallet can sign; the registry can
    verify (HMAC stand-in, see module docstring)."""

    name: str
    _key: bytes = field(repr=False)

    @classmethod
    def new(cls, name: str, secret: bytes) -> "Wallet":
        return cls(name, secret)

    def sign(self, digest: bytes) -> bytes:
        return hmac.new(self._key, digest, hashlib.sha256).digest()

    @property
    def verification_key(self) -> bytes:
        return self._key


def spend_digest(spend_id: str) -> bytes:
    return hashlib.sha256(f"SATD-BONDED-SPEND:{spend_id}".encode()).digest()


def attestation_digest(epoch: int, statement: str) -> bytes:
    return hashlib.sha256(f"SATD-ATTEST:{epoch}:{statement}".encode()).digest()


@dataclass
class Party:
    name: str
    verification_key: bytes
    bond_cents: int = 0
    custodied_cents: int = 0
    exit_requested_day: int | None = None
    slashed: bool = False
    last_heartbeat_epoch: int = 0
    authorized_spends: set = field(default_factory=set)


@dataclass
class Incident:
    """One slashing: who lost what, and what the bond can cover.

    Claims are a snapshot taken at slash time. Compensation is
    ``min(loss, bond * loss / total_loss)`` per claimant, floor division,
    so order of claiming changes nothing and the dust remainder is
    declared, not swept to whoever came first. Bond above the loss goes
    to the insurance pool, not as a windfall that would pay people to
    arrange thefts of their own deposits.
    """

    party: str
    bond_cents: int
    losses: dict  # holder -> cents lost
    claimed: set = field(default_factory=set)

    @property
    def total_loss(self) -> int:
        return sum(self.losses.values())

    def entitlement(self, holder: str) -> int:
        loss = self.losses.get(holder, 0)
        if loss == 0 or self.total_loss == 0:
            return 0
        if self.bond_cents >= self.total_loss:
            return loss
        return self.bond_cents * loss // self.total_loss

    @property
    def insurance_remainder(self) -> int:
        paid = sum(self.entitlement(h) for h in self.losses)
        return self.bond_cents - paid


class BondRegistry:
    """The shared core: bonds, objective evidence, slashing, exit.

    This is the part a contract chain (layer 1 or layer 2) would run in
    the hybrid design, while the bitcoin never leaves Bitcoin. It judges
    exceptions; it is not in the path of daily payments.
    """

    def __init__(
        self,
        unbonding_delay_days: int = 14,
        silence_penalty_bps: int = 10,  # EXAMPLE: 0.10% of bond per missed epoch
    ):
        self.day = 0
        self.unbonding_delay_days = unbonding_delay_days
        self.silence_penalty_bps = silence_penalty_bps
        self.parties: dict[str, Party] = {}
        self.incidents: list[Incident] = []
        self.insurance_cents = 0
        self.paid_cents: dict[str, int] = {}

    def advance(self, days: int) -> None:
        self.day += days

    def lock_bond(self, wallet: Wallet, cents: int) -> Party:
        if cents <= 0:
            raise Refused("empty bond")
        p = self.parties.get(wallet.name)
        if p is None:
            p = Party(wallet.name, wallet.verification_key)
            self.parties[wallet.name] = p
        if p.slashed:
            raise Refused("slashed party cannot re-bond under the same identity")
        if p.verification_key != wallet.verification_key:
            raise Refused("evidence key is pinned")
        p.bond_cents += cents
        p.exit_requested_day = None
        return p

    def authorize_spend(self, name: str, spend_id: str) -> None:
        """The committed set, declared before the money moves: in SATD
        terms the CET/refund/roll hashes registered at vault setup."""
        self.parties[name].authorized_spends.add(spend_id)

    def _verify(self, p: Party, digest: bytes, signature: bytes) -> bool:
        expected = hmac.new(p.verification_key, digest, hashlib.sha256).digest()
        return hmac.compare_digest(expected, signature)

    def _slash(self, p: Party, losses: dict) -> Incident:
        incident = Incident(p.name, p.bond_cents, dict(losses))
        p.bond_cents = 0
        p.slashed = True
        self.incidents.append(incident)
        self.insurance_cents += incident.insurance_remainder
        return incident

    def slash_unauthorized_spend(
        self, name: str, spend_id: str, signature: bytes, losses: dict
    ) -> Incident:
        p = self.parties[name]
        if p.slashed or p.bond_cents == 0:
            raise Refused("nothing to slash")
        if spend_id in p.authorized_spends:
            raise Refused("spend was in the committed set: not evidence")
        if not self._verify(p, spend_digest(spend_id), signature):
            raise Refused("not the party's signature: accusation fails")
        return self._slash(p, losses)

    def slash_equivocation(
        self, name: str, epoch: int, statement_a: str, sig_a: bytes,
        statement_b: str, sig_b: bytes, losses: dict,
    ) -> Incident:
        p = self.parties[name]
        if p.slashed or p.bond_cents == 0:
            raise Refused("nothing to slash")
        if statement_a == statement_b:
            raise Refused("same statement twice is not equivocation")
        if not self._verify(p, attestation_digest(epoch, statement_a), sig_a):
            raise Refused("bad signature A")
        if not self._verify(p, attestation_digest(epoch, statement_b), sig_b):
            raise Refused("bad signature B")
        return self._slash(p, losses)

    def claim(self, incident: Incident, holder: str) -> int:
        if holder in incident.claimed:
            raise Refused("already claimed")
        amount = incident.entitlement(holder)
        incident.claimed.add(holder)
        self.paid_cents[holder] = self.paid_cents.get(holder, 0) + amount
        return amount

    def heartbeat(self, name: str, epoch: int) -> None:
        self.parties[name].last_heartbeat_epoch = epoch

    def penalize_silence(self, name: str, current_epoch: int) -> int:
        """Small, automatic, and not slashing: a judge who goes quiet
        bleeds a declared fraction per missed epoch to insurance. Silence
        is observable; its cause (crash, coercion, censorship) is not,
        which is why the penalty is small and the exit door stays open."""
        p = self.parties[name]
        missed = current_epoch - p.last_heartbeat_epoch
        if missed <= 0 or p.slashed:
            return 0
        penalty = p.bond_cents * self.silence_penalty_bps * missed // 10_000
        penalty = min(penalty, p.bond_cents)
        p.bond_cents -= penalty
        self.insurance_cents += penalty
        p.last_heartbeat_epoch = current_epoch
        return penalty

    def request_exit(self, name: str) -> None:
        p = self.parties[name]
        if p.custodied_cents != 0:
            raise Refused("still custodying: hand the bitcoin back first")
        if p.bond_cents == 0 or p.slashed:
            raise Refused("no bond to withdraw")
        p.exit_requested_day = self.day

    def withdraw_bond(self, name: str) -> int:
        p = self.parties[name]
        if p.exit_requested_day is None:
            raise Refused("exit not requested")
        if self.day < p.exit_requested_day + self.unbonding_delay_days:
            raise Refused("unbonding delay: late evidence must still land")
        if p.custodied_cents != 0:
            raise Refused("still custodying")
        amount, p.bond_cents, p.exit_requested_day = p.bond_cents, 0, None
        return amount


class BondedWrapped(BondRegistry):
    """Bonded-custodian wrapped bitcoin: mint only under coverage.

    Custody is sharded per custodian (each bonds its own shard; see
    economics.capital_per_dollar). Tokens are fungible in this model,
    which names a real design debt: if one shard is stolen, either every
    holder shares the loss pro-rata or tokens must carry their shard.
    This simulation takes the pro-rata road and says so.
    """

    def __init__(self, bond_ratio: Fraction = Fraction(3, 2), **kw):
        super().__init__(**kw)
        self.bond_ratio = bond_ratio
        self.balances: dict[str, int] = {}
        self.used_deposits: set = set()
        self.stolen_cents = 0

    @property
    def total_supply(self) -> int:
        return sum(self.balances.values())

    def required_bond(self, custodied_cents: int) -> int:
        exact = self.bond_ratio * custodied_cents
        return -(-exact.numerator // exact.denominator)  # ceiling

    def mint(self, custodian: str, deposit_id: str, to: str,
             units: int, custodied_cents: int) -> None:
        p = self.parties.get(custodian)
        if p is None or p.bond_cents == 0:
            raise Refused("no bond, no mint")
        if p.slashed or p.exit_requested_day is not None:
            raise Refused("slashed or exiting custodian cannot mint")
        if deposit_id in self.used_deposits:
            raise Refused("deposit already minted: double-mint refused")
        if units <= 0 or custodied_cents <= 0:
            raise Refused("empty mint")
        if p.bond_cents < self.required_bond(p.custodied_cents + custodied_cents):
            raise Refused("bond does not cover custody at the declared ratio")
        self.used_deposits.add(deposit_id)
        p.custodied_cents += custodied_cents
        self.balances[to] = self.balances.get(to, 0) + units

    def redeem(self, holder: str, custodian: str, units: int,
               released_cents: int) -> None:
        if self.balances.get(holder, 0) < units or units <= 0:
            raise Refused("bad redeem")
        p = self.parties[custodian]
        if released_cents > p.custodied_cents:
            raise Refused("releasing more than custodied")
        self.balances[holder] -= units
        p.custodied_cents -= released_cents

    def revalue(self, custodian: str, new_custodied_cents: int) -> bool:
        """Price moved; coverage is a fact to re-check, not a mint-time
        memory. Returns True while covered. An uncovered custodian can
        mint nothing new (the mint rule already refuses) and must top up
        or shed custody -- forcing that, in a crash, is the procyclical
        problem economics.py names."""
        p = self.parties[custodian]
        p.custodied_cents = new_custodied_cents
        return p.bond_cents >= self.required_bond(new_custodied_cents)

    def losses_pro_rata(self, stolen_cents: int) -> dict:
        """Fungible token, one shard stolen: every holder's loss share."""
        supply = self.total_supply
        if supply == 0:
            return {}
        return {h: stolen_cents * b // supply
                for h, b in self.balances.items() if b > 0}


class CustodialWrapped:
    """The unbonded variant, same surface, no bond anywhere.

    It is cheaper in locked capital by exactly the bond, and this class
    exists so tests can state what was bought with the saving: one party
    can take everything, redemption becomes a request, compensation is
    zero, and the holders' remedy is a court in the custodian's
    jurisdiction -- for a project whose premise is not needing one.
    """

    def __init__(self):
        self.balances: dict[str, int] = {}
        self.custodied_cents = 0
        self.used_deposits: set = set()

    def mint(self, deposit_id: str, to: str, units: int, custodied_cents: int) -> None:
        if deposit_id in self.used_deposits:
            raise Refused("deposit already minted")
        self.used_deposits.add(deposit_id)
        self.custodied_cents += custodied_cents
        self.balances[to] = self.balances.get(to, 0) + units

    def steal_everything(self) -> int:
        taken, self.custodied_cents = self.custodied_cents, 0
        return taken

    def redeem(self, holder: str, units: int, cents: int) -> None:
        if cents > self.custodied_cents:
            raise Refused("the bitcoin is gone; there is no bond to slash")
        if self.balances.get(holder, 0) < units:
            raise Refused("bad redeem")
        self.balances[holder] -= units
        self.custodied_cents -= cents

    def compensation_available_cents(self) -> int:
        return 0


class HybridTribunal(BondRegistry):
    """Backing stays on Bitcoin; the contract chain only judges.

    Judges lock bonds in the registry. A vault (or an epoch of vaults)
    may be registered only while the slashable coalition stake covers
    what that coalition could take from it, at the declared safety
    factor -- the supply cap of economics.py, enforced instead of hoped
    for. Daily payments, rolls and redemptions never touch this registry;
    it sees bond locks, renewals, and, rarely, evidence.
    """

    def __init__(self, n: int = 7, t: int = 5,
                 safety_factor: Fraction = Fraction(3, 2), **kw):
        super().__init__(**kw)
        self.n, self.t, self.safety_factor = n, t, safety_factor
        self.registered_exposure_cents = 0
        self.vaults: dict[str, int] = {}

    def coalition_stake_cents(self) -> int:
        """Slashable stake of the *cheapest* t judges: the coalition that
        matters is the one with least to lose, not the average."""
        bonds = sorted(p.bond_cents for p in self.parties.values()
                       if not p.slashed)
        if len(bonds) < self.t:
            return 0
        return sum(bonds[: self.t])

    def exposure_cap_cents(self) -> int:
        return int(Fraction(self.coalition_stake_cents()) / self.safety_factor)

    def register_vault(self, vault_id: str, exposure_cents: int,
                       committed_spends: tuple = ()) -> None:
        """``exposure_cents`` is what a coalition could take (the vault's
        whole value in the sizing scenario), not the token par. Refused
        beyond the cap: growth requires more stake first."""
        if vault_id in self.vaults:
            raise Refused("vault already registered")
        if self.registered_exposure_cents + exposure_cents > self.exposure_cap_cents():
            raise Refused("exposure beyond slashable stake: post more bond first")
        self.vaults[vault_id] = exposure_cents
        self.registered_exposure_cents += exposure_cents
        for name in self.parties:
            for spend in committed_spends:
                self.authorize_spend(name, spend)

    def close_vault(self, vault_id: str) -> None:
        self.registered_exposure_cents -= self.vaults.pop(vault_id)

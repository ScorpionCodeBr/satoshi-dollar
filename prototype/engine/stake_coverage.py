"""The stake-coverage gate, inside the engine's mint path (item 6).

The tier cap (``supply_cap.py``) stops births past a number of cents.
This gate stops births past the guarantee actually standing behind
them: disjoint bonded shards, one bond promised once, the threshold
share charged per vault, a declared safety margin, and a price that
enters only as a dated attestation -- never invented here, and refused
when stale, because a stale *high* price is exactly how a mint would
understate the satoshis it puts within a stealing coalition's reach.

One rule, not a third copy of it
--------------------------------
The charge rule is the theft tribunal contract's summed-coverage gate
(``prototype/judges/contracts/src/TheftTribunal.sol``): every consent
charges ``ceil(coverage / minJudgeSigners)`` against the judge's bond
and a consent that would take the sum of charges above the bond is
refused; equal passes, one unit over does not.  Solidity cannot be
imported, so the formula is restated here and a parity test pins both
the arithmetic and the contract source lines it restates -- if the
contract's rule changes, that test fails instead of the two drifting
apart in silence.  The sizing the contract deliberately leaves to the
parties is the security profile's (``prototype/judges/
security_profile.py``, also parity-pinned): coverage is the 1.5 safety
margin times everything reachable, shards are disjoint, exposure is
satoshis first.  Reachable here is the whole funded lock -- the 2C
vault *plus* the pre-funded stability buffer, which sits in the same
lock and which the profile's cents conversion did not have in hand;
counting it is the conservative side of the line.

Named divergences from the contract, each deliberate:

* **Denomination.**  Tribunal bonds are bond-asset units on another
  chain (a seizable bond is not bitcoin); engine bonds here are
  satoshis, so coverage in satoshis is price-invariant after the mint
  instant.  The tribunal bond's price drift between registration and
  theft remains its own open item; nothing here prices that asset.
* **The margin is enforced, not sized by parties.**  The contract
  gates 1x the registered coverage; this engine registers
  ``ceil(1.5 x exposure)`` itself, so no caller can register a small
  coverage number and pass.
* **Partial withdrawal down to the committed sum** is allowed; the
  contract's bond leaves all-or-nothing after liability.  The
  committed sum already carries the margin, so what stands never
  falls below what was promised.
* **Release is stricter than the contract's.**  The contract cannot
  see an honest settlement, so time alone frees a charge.  This
  engine can see its own vault state, so a charge frees only after
  the liability end *and* with the vault no longer active or
  defaulted.  A roll frees nothing: the successor is charged beside
  the predecessor until the predecessor's liability has passed, the
  same capital overlap the contract names.

What this does not close, stated plainly: bonds, shards and the price
arrive as attestations -- this engine verifies no Bitcoin lock, no
tribunal bond and no venue, so the gate is only as honest as those
inputs (the bridge, item 7, is where proof would replace attestation);
the incident halt is now wired (issuance_state.py, same day), and
the objection recorded here first -- an attested "theft happened"
flag is a pause switch wearing a costume -- is answered there, not
deleted: the verdict is still an attestation this engine cannot
verify, and what the machine guarantees is that the switch only ever
stops births, terminally, never resumes, mints or blocks an exit.
Depeg is still an attested event.  The regime is
declared at genesis or not at all -- a ledger that already minted
uncovered cannot switch it on and call the result covered -- and a
ledger that never declares it says so in its state, because the
Phase 1 bridge records carry no shard, bond or price yet.  Making it
the only regime is that bridge integration: built 2026-12-17 for mint
and roll in ``prototype/bridge/engine_wiring.py``, where the records
carry shard, Round 0 price and oracle set and the regime has no flag.
This engine raw, and the Phase 1 bridge, keep the declared-or-absent
shape above and are not covered paths; shard bonds remain pinned
numbers, not verified tribunal locks.  The verified door now exists
beside this one (``verified_bonds.py``, 2026-12-18): a gate that
refuses pinned registration outright and re-derives every bond from a
fresh, judge-signed, maturity-bound tribunal chain in labelled
emulation at each birth.  Since 2026-12-18 the wired bridge records
carry that evidence (version 3 mint/roll records, no bond number
pinned at genesis); a real contract state proof and a bond-asset
price source are what remains, stated in that module.
"""

SATS_PER_BTC = 100_000_000
VAULT_COLLATERAL_MULTIPLE = 2       # the lock holds 2C per $1 at entry
SAFETY_MARGIN_BPS = 15_000          # 1.5x reachable, the profile's margin
# Declared policy constants, not measured behaviour: an attested price
# older than one hour at the attested now is refused, and liability
# must outlast the vault cycle by a week so evidence lands on money
# that is still there.
MAX_PRICE_AGE_SECONDS = 3_600
LIABILITY_TAIL_SECONDS = 7 * 24 * 3600

_COVERAGE_KEYS = {"shard_id", "price_cents_per_btc", "price_attested_at",
                  "attested_now", "liability_end", "attestation_id"}


class CoverageRefused(ValueError):
    """The coverage rule said no.  The message says which rule."""


def _ceil_div(num, den):
    return -(-num // den)


def _int(value, what, low=0):
    if not isinstance(value, int) or isinstance(value, bool) \
            or value < low:
        raise CoverageRefused(
            f"{what} must be an integer >= {low}, not {value!r}")
    return value


def count_serialized_entries(node, limit):
    """Count the entries of a serialized subtree, stopping past ``limit``.

    Every dict key and every list/tuple element counts as one entry;
    containers are walked iteratively, so a deeply nested store cannot
    exhaust the call stack while being counted.  The count is exact up
    to ``limit``; once it exceeds ``limit`` the walk stops and returns
    a value above ``limit`` -- callers judge "oversized" from that,
    never an exact total, so a hostile store is refused after at most
    ``limit`` steps instead of after a full deep copy or replay.
    """
    count = 0
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            count += len(current)
            if count > limit:
                return count
            stack.extend(current.values())
        elif isinstance(current, (list, tuple)):
            count += len(current)
            if count > limit:
                return count
            stack.extend(current)
    return count


def exposure_sats(mint_cents, stability_buffer_cents, price_cents_per_btc):
    """Satoshis one mint puts within reach: 2C plus buffer, ceiling.

    A fraction of a satoshi of exposure is exposure; rounding never
    flatters the issuer."""
    _int(mint_cents, "mint_cents", 1)
    _int(stability_buffer_cents, "stability_buffer_cents")
    _int(price_cents_per_btc, "price_cents_per_btc", 1)
    cents = VAULT_COLLATERAL_MULTIPLE * mint_cents + stability_buffer_cents
    return _ceil_div(cents * SATS_PER_BTC, price_cents_per_btc)


def coverage_sats(exposure):
    """What must stand behind the exposure: the declared 1.5 margin."""
    return _ceil_div(_int(exposure, "exposure_sats", 1) * SAFETY_MARGIN_BPS,
                     10_000)


def coverage_charge_sats(coverage, threshold):
    """One judge's charge for one vault: ceil(coverage / threshold).

    The tribunal contract's ``_coverageCharge``, restated and
    parity-pinned by test: at least ``threshold`` judges must sign a
    theft (or the set is slashed collectively), so the thieves'
    charges always sum to at least the coverage."""
    return _ceil_div(_int(coverage, "coverage_sats", 1),
                     _int(threshold, "threshold", 1))


class StakeCoverage:
    """Disjoint shards, summed charges, dated prices.  Refusals only."""

    def __init__(self):
        self.required = False
        self.shards = {}    # shard_id -> {"threshold": t, "bonds": {j: sats}}
        self.charges = {}   # vault_id -> charge record (see commit)
        self.clock = 0      # latest attested now; never runs backwards

    # -- clock and inputs ---------------------------------------------------

    def _accept_now(self, attested_now):
        _int(attested_now, "attested_now")
        if attested_now < self.clock:
            raise CoverageRefused(
                f"attested_now {attested_now} regresses below the latest "
                f"coverage attestation {self.clock}; a clock that runs "
                "backwards makes every stale price fresh again")
        self.clock = attested_now
        return attested_now

    def _shard(self, shard_id):
        shard = self.shards.get(shard_id)
        if shard is None:
            raise CoverageRefused(f"unknown coverage shard {shard_id!r}")
        return shard

    # -- regime, shards, bonds ------------------------------------------------

    def require(self):
        if self.required:
            raise CoverageRefused("stake coverage is already required; "
                                  "the regime has no off switch")
        self.required = True

    def register_shard(self, shard_id, bonds_sats, threshold):
        if not self.required:
            raise CoverageRefused("declare the coverage regime first; "
                                  "shards on an uncovered ledger would "
                                  "be decoration")
        if shard_id in self.shards:
            raise CoverageRefused(f"shard {shard_id!r} already registered")
        if not isinstance(bonds_sats, dict) or not bonds_sats:
            raise CoverageRefused("bonds_sats must name at least one judge")
        for judge, sats in bonds_sats.items():
            if not isinstance(judge, str) or not judge:
                raise CoverageRefused(f"judge must be a name, not {judge!r}")
            _int(sats, f"bond of {judge!r}", 1)  # no empty seats
        _int(threshold, "threshold", 1)
        if threshold > len(bonds_sats):
            raise CoverageRefused("need 0 < threshold <= number of judges")
        taken = {j for s in self.shards.values() for j in s["bonds"]}
        shared = taken & set(bonds_sats)
        if shared:
            raise CoverageRefused(
                f"judges {sorted(shared)} already guard another shard: "
                "disjoint means disjoint, or the blast radius rejoins "
                "and one bond answers for two pots")
        self.shards[shard_id] = {"threshold": threshold,
                                 "bonds": dict(sorted(bonds_sats.items()))}
        return self.shard_state(shard_id)

    def committed_sats(self, judge):
        """Everything this judge's bond already answers for, expired
        but unreleased charges included: an upper bound on live
        commitment, never an understatement (the contract's rule)."""
        return sum(c["charge_sats"] for c in self.charges.values()
                   if judge in c["judges"])

    def top_up_bond(self, shard_id, judge, sats):
        shard = self._shard(shard_id)
        if judge not in shard["bonds"]:
            raise CoverageRefused(f"{judge!r} is not a judge of {shard_id!r}")
        shard["bonds"][judge] += _int(sats, "sats", 1)
        return self.shard_state(shard_id)

    def withdraw_bond(self, shard_id, judge, sats):
        shard = self._shard(shard_id)
        if judge not in shard["bonds"]:
            raise CoverageRefused(f"{judge!r} is not a judge of {shard_id!r}")
        _int(sats, "sats", 1)
        committed = self.committed_sats(judge)
        if shard["bonds"][judge] - sats < committed:
            raise CoverageRefused(
                f"withdrawal would leave {shard['bonds'][judge] - sats} "
                f"sats under {committed} committed: the bond does not "
                "leave from under live coverage")
        shard["bonds"][judge] -= sats
        return self.shard_state(shard_id)

    # -- the mint gate --------------------------------------------------------

    def derive(self, vault_id, mint_cents, stability_buffer_cents,
               cycle_days, coverage):
        """The exact charge record this birth would book, or a refusal.

        No state moves: the clock, the charges and the bonds are read
        only, so a birth-certificate signer can commit to the record
        before booking and the booking re-derives it against the
        state standing then (birth_proof.py v3).  A record derived
        against yesterday's shard, price or committed sum is not a
        promise this gate keeps -- commit() derives again."""
        if not isinstance(coverage, dict) or set(coverage) != _COVERAGE_KEYS:
            raise CoverageRefused(
                f"coverage must have exactly the keys "
                f"{sorted(_COVERAGE_KEYS)}")
        if vault_id in self.charges:
            raise CoverageRefused(f"vault {vault_id!r} already charged")
        shard = self._shard(coverage["shard_id"])
        now = _int(coverage["attested_now"], "attested_now")
        if now < self.clock:
            raise CoverageRefused(
                f"attested_now {now} regresses below the latest "
                f"coverage attestation {self.clock}; a clock that runs "
                "backwards makes every stale price fresh again")
        priced_at = _int(coverage["price_attested_at"], "price_attested_at")
        if priced_at > now:
            raise CoverageRefused("price attested in the future")
        if now - priced_at > MAX_PRICE_AGE_SECONDS:
            raise CoverageRefused(
                f"price is {now - priced_at} seconds old, past the "
                f"{MAX_PRICE_AGE_SECONDS} allowed: a stale high price "
                "understates the satoshis a mint puts within reach")
        liability_end = _int(coverage["liability_end"], "liability_end")
        earliest = now + cycle_days * 86_400 + LIABILITY_TAIL_SECONDS
        if liability_end < earliest:
            raise CoverageRefused(
                f"liability ends at {liability_end}, before the cycle "
                f"plus its tail ({earliest}): coverage that expires "
                "while the vault lives is a promise with a trapdoor")
        exposure = exposure_sats(mint_cents, stability_buffer_cents,
                                 coverage["price_cents_per_btc"])
        covered = coverage_sats(exposure)
        charge = coverage_charge_sats(covered, shard["threshold"])
        for judge, bond in shard["bonds"].items():
            committed = self.committed_sats(judge)
            if committed + charge > bond:
                raise CoverageRefused(
                    f"uncovered mint refused: judge {judge!r} has "
                    f"{committed} sats committed and this vault charges "
                    f"{charge} more against a bond of {bond}; one bond "
                    "is promised once, and missing guarantee stops "
                    "issuance instead of borrowing credibility")
        record = {
            "shard_id": coverage["shard_id"],
            "judges": sorted(shard["bonds"]),
            "threshold": shard["threshold"],
            "exposure_sats": exposure,
            "coverage_sats": covered,
            "charge_sats": charge,
            "price_cents_per_btc": coverage["price_cents_per_btc"],
            "price_attested_at": priced_at,
            "liability_end": liability_end,
            "attestation_id": coverage["attestation_id"],
        }
        return record

    def commit(self, vault_id, mint_cents, stability_buffer_cents,
               cycle_days, coverage):
        """Charge one vault against one shard, or refuse the birth.

        Splitting a mint across vaults, epochs or rapid successive
        mints changes nothing: the sum of charges is what is checked,
        per judge, against the bond standing now.  Derivation is
        derive() above, whole; committing only advances the clock
        and books the charge it returned."""
        record = self.derive(vault_id, mint_cents,
                             stability_buffer_cents, cycle_days, coverage)
        self.clock = coverage["attested_now"]
        self.charges[vault_id] = record
        return dict(record)

    def release(self, vault_id, attested_now):
        """Free a charge after its liability end, never early.  The
        ledger additionally refuses while its own vault is active or
        defaulted; time is necessary here, not sufficient there."""
        record = self.charges.get(vault_id)
        if record is None:
            raise CoverageRefused(f"nothing committed for {vault_id!r}")
        now = self._accept_now(attested_now)
        if now <= record["liability_end"]:
            raise CoverageRefused(
                f"coverage still live until {record['liability_end']}: "
                "a vault that merely looks finished frees nothing")
        del self.charges[vault_id]
        return record

    # -- state ------------------------------------------------------------------

    def shard_state(self, shard_id):
        shard = self._shard(shard_id)
        return {
            "shard_id": shard_id,
            "threshold": shard["threshold"],
            "bonds_sats": dict(shard["bonds"]),
            "committed_sats": {j: self.committed_sats(j)
                               for j in shard["bonds"]},
        }

    def to_dict(self):
        return {"required": self.required, "clock": self.clock,
                "shards": {k: {"threshold": v["threshold"],
                               "bonds": dict(v["bonds"])}
                           for k, v in sorted(self.shards.items())},
                "charges": {k: dict(v)
                            for k, v in sorted(self.charges.items())}}

    @classmethod
    def from_dict(cls, data):
        # Shape and types only: the ledger's audit replay is what
        # proves the numbers, by re-deriving them from the event log.
        if not isinstance(data, dict) or set(data) != {
                "required", "clock", "shards", "charges"} \
                or not isinstance(data["required"], bool) \
                or not isinstance(data["shards"], dict) \
                or not isinstance(data["charges"], dict):
            raise CoverageRefused("serialized stake coverage has wrong shape")
        gate = cls()
        gate.required = data["required"]
        gate.clock = _int(data["clock"], "clock")
        gate.shards = data["shards"]
        gate.charges = data["charges"]
        return gate

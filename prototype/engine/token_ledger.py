"""Phase 2 emulated rollup token ledger for Satoshi Dollar (SATD).

This is an in-memory emulation of the rollup accounting described in
DLC_ORACLE_SPEC.md section 9: SATD balances, per-vault BULL2 series,
vault state, and the insurance fund. It is pure Python, integer cents
only (no floats anywhere), and deterministic: the same sequence of
operations always produces the same state, and ``audit()`` re-derives
the whole state by replaying the append-only event log.

Design decisions pinned here (DECISIONS.md, 2026-12-15):

- Citrea is the Phase 2 deployment target; this engine is
  rollup-agnostic accounting and deploys nothing.
- BULL2 is a tradable token, issued 1:1 against funded vaults only
  (one unit per cent of vault notional ``M``), minted and burned with
  the vault lifecycle. BULL2 is a single-cycle claim on the locked
  HP leg, distributed to holders of record at settlement; nobody
  carries an uncapped top-up obligation (remediation 2026-12-17).
- Rolls are fee-free by decision (AUD-19 reading (a)), here and in
  the Phase 1 ledger.

Conservation model
------------------
SATD is fungible; the insurance fund and the fee sink hold ordinary
SATD balances in reserved system accounts, so they are part of supply.

- Activation of a vault with notional ``M`` increases total supply by
  exactly ``M``: ``M - mint_fee`` to the user, the mint fee split
  between the insurance fund and the fee sink.
- A redeem of gross amount ``A`` burns ``A`` from the holder and
  re-credits the redeem fee to the fund/sink, so supply falls by
  ``A - fee`` and the holder's net BTC claim is ``A - fee`` (further
  reduced by any recorded haircut). A vault closes when cumulative
  gross redeemed equals ``M``; because the mint fee was issued to the
  fund/sink rather than the user, reaching ``M`` gross can require
  SATD that originated as fees or from another vault. That is the
  fungible-pool reality, stated rather than hidden: ``close_vault``
  is the maturity/manual exit where a presenter burns the remaining
  ``M - redeemed`` gross with no redeem fee (mirroring the Phase 1
  ledger's fee-free maturity settle).
- A roll touches no SATD at all: the same SATD stays outstanding,
  backed by the successor vault with the same ``M``. Only the BULL2
  series rolls (old series burned, holder claims recorded, new series
  issued 1:1 to the successor's hedge provider of record).
- The stability fee is pre-funded in BTC with the lock, one
  negotiated cycle at a time; no SATD balance is billed. Accrual
  draws the buffer 20% fund claim / 80% HP claim, and a claim moves
  no SATD. Mint/redeem fees split 50% fund (pending SATD, swept to
  a satoshi reserve), 30% keeper pool, 20% oracle pool. A vault
  settled on L1 without a roll becomes escrow backing plus a
  socialised loss pool every redemption bears pro-rata; any holder
  may queue a block-clocked FIFO forced redemption. L1 facts enter
  as attested proof ids -- this engine verifies no chain.

Invariant: at all times, total SATD supply (including system
accounts) equals the sum of ``M`` over every vault ever activated,
minus cumulative net redeem burns (gross minus fee), minus cumulative
close burns, minus cumulative insurance draws. ``audit()`` checks the
stronger statement that replaying the event log reproduces every
balance, supply, and vault record exactly.

Fee splitting and rounding: the redeem fee rounds UP,
``ceil(amount * REDEEM_FEE_BPS / 10_000)``, in every exit path that
charges it (vault redeem, forced exit, escrow redeem, the FIFO
forced-redemption queue). Floor made it optional: at 10 bps a
999-cent redeem paid 0, so slicing any amount into pieces of at
most 999 cents redeemed fee-free. Ceiling is superadditive, so no
slicing pays less than the whole; a positive amount pays at least
1 cent with no separate minimum, the overcharge against the exact
10 bps is strictly under 1 cent per redeem, and multiples of 1,000
cents pay exactly what floor charged. The dust price is stated: a
1-cent redeem pays its whole cent and claims 0 (rejecting it would
strand a 1-cent remainder forever), a 100-cent redeem pays 1 cent.
This diverges from the Phase 1 ledger (``prototype/cli/ledger.py``),
whose redeem fee still floors on the full vault mint -- one fee per
vault, never partial, so at most 1 cent per vault and not sliceable
per redeem; the bridge validates the Phase 1 record against the
Phase 1 formula and reports both fees. The mint fee still floors
here too, matching Phase 1: slicing a mint into sub-1,000-cent
vaults would evade it in this emulation (no minimum mint; each
vault needs its own attested funded lock, whose real L1 cost dwarfs
1 cent), and changing it is a cross-ledger decision, not an
engine-only one. The stability fee floors once on the cumulative
days, so slicing accruals cannot reduce it. The insurance fund
share is ``fee * share_bps // 10_000`` (floor) and the remainder
goes to the fee sink, so the parts always sum exactly to the fee --
which leaves a measured split limit: a 1-cent fee gives the fund 0
and the oracle pool the whole cent, so slicing into 1,000-cent
pieces starves the fund at no cost to the slicer; closing that
needs a global remainder carry across fees. Haircuts round
up (ceil) so a recorded haircut never understates the loss. The fund
target is 10.5% of supply, rounded up; while the fund is at or above
target (checked before the fee credit, against the supply after the
operation's own issuance/burn), the share that would go to the fund
goes to the fee sink instead (spec section 7: funding "until the
target is reached"). A share that crosses the target from below is
credited in full; the redirect applies from the next fee onward.

There are no admin functions: no mint without a caller-attested
funded-lock event, no balance editing, no pause switch. Pause,
oracle rotation and the adjudicated-theft halt are one explicit
state machine (``issuance_state.py``) driven by sequenced attested
events: the section 5.4 breaker rejects minting only, a failed
oracle set rejects mint and roll until a timelocked rotation
completes, and an attested tribunal verdict halts issuance
terminally -- no resume method, exits open in every state.

Forced exit (spec section 9, ``force_exit(vault_id, proof)``) is the
L1 escape if the sequencer censors: the vault's user records a
forced-exit request, and after a 7-day window may execute it even if
the sequencer never included a redeem. Executing burns the remaining
gross notional with exactly the economics of a full redeem of that
remainder -- same redeem fee, same fund/sink split, same haircut --
so forced exit is never a fee dodge. It records the exit claim and
closes the vault (``close_reason = "force_exit"``, BULL2 series
burned with claims recorded); it does not move BTC, whose payout
still needs the oracle attestation and the L1 DLC settlement. A
pending request does not freeze the vault: partial redeems proceed,
a full redeem or a close clears the request as moot, and a roll
transfers the request to the successor vault with the same deadline,
so a roll cannot defeat or reset the escape window. The circuit
breaker never blocks requesting, cancelling, or executing.

Limits: accounts are bare string ids with no signatures or
authentication -- the caller is a trusted sequencer. A
A ``lock_proof_id`` alone is an opaque
attestation string in the undeclared regime, stated as such; under
the genesis birth-proof regime (``birth_proof.py``) every mint and
roll instead carries a pinned verifier's certificate this engine
re-derives and binds to the exact birth, and one lock proof births
once in either regime. Forced-exit timestamps are caller-supplied attested values,
not L1 block time: the engine only enforces that they never go
backwards (a monotonic attested clock), so a lying clock defeats
the 7-day window -- anchoring the request on L1 is what makes the
window real. Proof of DLC ownership is represented here by
``requester == vault user`` (in the signed layer, by the signature);
SATD holders who are not the vault's user cannot force-exit, because
they hold fungible SATD while the vault leg belongs to the user.
Nothing here deploys to Citrea or anywhere else, creates a real
token, or touches real funds.
"""

from __future__ import annotations

import copy

try:
    from supply_cap import CAP_TIERS_CENTS, CLEAN_BLOCKS_REQUIRED, SupplyCap
    from stake_coverage import (CoverageRefused, StakeCoverage,
                                count_serialized_entries)
    from issuance_state import IssuanceRefused, IssuanceState
    from birth_proof import (MIN_CONFIRMATIONS_FLOOR, BirthProofRefused,
                             BirthProofRegime,
                             verified_bond_set_commitment)
except ImportError:  # imported as part of a package
    from .supply_cap import CAP_TIERS_CENTS, CLEAN_BLOCKS_REQUIRED, SupplyCap  # type: ignore
    from .stake_coverage import CoverageRefused, StakeCoverage  # type: ignore
    from .issuance_state import IssuanceRefused, IssuanceState  # type: ignore
    from .birth_proof import (MIN_CONFIRMATIONS_FLOOR, BirthProofRefused,  # type: ignore
                              BirthProofRegime,
                              verified_bond_set_commitment)

def _verified_bonds_module():
    """Lazy: verified_bonds imports the signed-intents keys, which
    import this ledger; the regime is declared long after both load."""
    try:
        import verified_bonds
    except ImportError:  # imported as part of a package
        from . import verified_bonds  # type: ignore
    return verified_bonds


MINT_FEE_BPS = 10
REDEEM_FEE_BPS = 10
STABILITY_FEE_BPS_ANNUAL = 300
FUND_SHARE_MINT_REDEEM_BPS = 5_000   # 50% of mint/redeem fees, spec section 7
FUND_SHARE_STABILITY_BPS = 2_000     # 20% of the stability fee
FUND_TARGET_BPS = 1_050              # 10.5% of SATD supply, spec section 7

INSURANCE_FUND_ACCOUNT = "system:insurance-fund"
FEE_SINK_ACCOUNT = "system:fee-sink"
# AUD-14: the mint/redeem sink share is no longer orphaned. Of each
# mint/redeem fee: 50% insurance fund (pending SATD, swept to BTC),
# 30% keeper incentive pool, 20% oracle compensation pool.
KEEPER_POOL_ACCOUNT = "system:keeper-pool"
ORACLE_POOL_ACCOUNT = "system:oracle-pool"
FORCED_REDEEM_ESCROW_ACCOUNT = "system:forced-redeem-escrow"
RESERVED_ACCOUNTS = frozenset({INSURANCE_FUND_ACCOUNT, FEE_SINK_ACCOUNT,
                               KEEPER_POOL_ACCOUNT, ORACLE_POOL_ACCOUNT,
                               FORCED_REDEEM_ESCROW_ACCOUNT})
FORCE_EXIT_WINDOW_BLOCKS = 1008  # 7 days of Bitcoin blocks (AUD-06)
PENDING_FUND_SWEEP_BPS = 25      # sweep due above 0.25% of supply
MAX_FUND_COINS_PER_SWEEP = 64    # one consolidation, bounded as batches are

MAX_ID_LENGTH = 128
MAX_AMOUNT_CENTS = 10 ** 18
# Total entries (events + vaults + balance entries + pending forced
# exits, plus every entry nested inside the issuance, stake-coverage
# and remediation sub-stores) a serialized ledger passed to
# ``from_dict`` may carry.  The length is judged before any entry is
# deep-copied or replayed, so an oversized store is refused in O(1)
# instead of after a full replay; the bound matches the accrual
# verdict book's MAX_ENTRIES.  A store above it is not "slow", it is
# refused -- this is the declared limit.  (Round 41: the sub-stores
# were not counted at first, so a store could carry a million nested
# remediation entries under a small top-level count and pay the full
# deep-copy + replay before refusal -- measured 26 s.)
MAX_SERIALIZED_ENTRIES = 100_000

FORCE_EXIT_WINDOW_SECONDS = 7 * 24 * 3600   # 7-day window, spec section 9
MAX_TIMESTAMP = 2 ** 63 - 1                 # attested Unix seconds bound

VAULT_ACTIVE = "ACTIVE"
VAULT_DEFAULTED = "DEFAULTED"
VAULT_CLOSED = "CLOSED"      # fully redeemed or presenter-burned
VAULT_ROLLED = "ROLLED"      # superseded by a successor vault

CLOSE_REASONS = frozenset({"maturity", "roll_trigger", "manual"})

ROLL_FEE_NOTE = (
    "roll is fee-free by decision (audit remediation 2026-12-17, "
    "AUD-19 reading (a)); Phase 1 successor activation charges no "
    "mint fee either"
)

FORCE_EXIT_NOTE = (
    "forced exit records the exit claim and closes the vault; "
    "the BTC payout still needs the oracle attestation and the "
    "L1 DLC settlement -- no BTC moves in this engine"
)


class TokenLedgerError(ValueError):
    """Any rejected operation. Rejection is atomic: state is unchanged."""


class AuditError(TokenLedgerError):
    """The event log does not re-derive the live state."""


def _check_id(value, what):
    if not isinstance(value, str) or isinstance(value, bool):
        raise TokenLedgerError(f"{what} must be a string, not {value!r}")
    if not value or value.strip() != value or len(value) > MAX_ID_LENGTH:
        raise TokenLedgerError(
            f"{what} must be a non-empty string of at most "
            f"{MAX_ID_LENGTH} characters with no surrounding "
            f"whitespace, not {value!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise TokenLedgerError(f"{what} must not contain control characters")
    return value


def _check_account(value, what="account"):
    _check_id(value, what)
    if value in RESERVED_ACCOUNTS:
        raise TokenLedgerError(
            f"{value!r} is a reserved system account and cannot be "
            f"used as a user {what}")
    return value


def _check_amount(value, what="amount_cents", allow_zero=False):
    if not isinstance(value, int) or isinstance(value, bool):
        raise TokenLedgerError(
            f"{what} must be an integer number of cents, not {value!r}")
    low = 0 if allow_zero else 1
    if value < low or value > MAX_AMOUNT_CENTS:
        raise TokenLedgerError(
            f"{what} must be between {low} and {MAX_AMOUNT_CENTS}, "
            f"not {value}")
    return value


def _check_bps(value, what, high=10_000):
    if not isinstance(value, int) or isinstance(value, bool) \
            or value < 0 or value > high:
        raise TokenLedgerError(
            f"{what} must be an integer between 0 and {high}, "
            f"not {value!r}")
    return value


def _check_timestamp(value, what):
    if not isinstance(value, int) or isinstance(value, bool) \
            or value < 0 or value > MAX_TIMESTAMP:
        raise TokenLedgerError(
            f"{what} must be an integer Unix timestamp between 0 and "
            f"{MAX_TIMESTAMP}, not {value!r}")
    return value


def _ceil_div(num, den):
    return -(-num // den)


def _redeem_fee_cents(amount_cents):
    """The one redeem-fee formula, for every exit path that pays it.

    Ceiling, never floor: at 10 bps floor charged 0 on any redeem
    of at most 999 cents, so slicing made the fee optional.
    Ceiling is superadditive (``ceil(a) + ceil(b) >= ceil(a + b)``),
    so no slicing of a total pays less than the total at once, and
    a positive amount pays at least 1 cent without a separate
    minimum rule. Forced exit uses it too: its economics are a full
    redeem of the remainder by design, and the user chooses that
    remainder by partial-redeeming first, so a floor there would be
    the one remaining fee dodge. ``audit()`` keeps no second copy:
    it replays the event log through these same methods.
    """
    return _ceil_div(amount_cents * REDEEM_FEE_BPS, 10_000)


# -- rollback journal -------------------------------------------------------
#
# _atomic used to deep-copy every state container on every operation:
# building N vaults through the public door cost O(N^2) (measured
# rounds 36-38: 1,000 vaults took ~15 s of CPU, ~99% of it deepcopy).
# The containers below journal their mutations while an operation
# runs -- first write of each dict key, a contents snapshot on first
# list mutation -- so rollback replays a short undo log instead of
# copying the world.  The small regime objects (cap, coverage, birth,
# issuance) still get a plain deep copy: they are constant-size in the
# number of vaults.  Equivalence with the deep-copy implementation is
# proven by a differential oracle (acceptances, refusal messages and
# serialized state compared step by step), not assumed.

_MISSING = object()


class _Journal:
    """One ledger's undo log; ``entries is None`` means disarmed."""

    __slots__ = ("entries", "op_id")

    def __init__(self):
        self.entries = None
        self.op_id = 0


def _wrap(value, journal):
    """Recursively wrap plain dicts/lists as journal-tracked ones."""
    if isinstance(value, _JDict):
        if value._j is journal:
            return value
        return _JDict(journal, value)
    if isinstance(value, _JList):
        if value._j is journal:
            return value
        return _JList(journal, value)
    if isinstance(value, dict):
        return _JDict(journal, value)
    if isinstance(value, list):
        return _JList(journal, value)
    return value


class _JDict(dict):
    """dict that journals the first write of each key per operation."""

    __slots__ = ("_j", "_jop", "_jseen")

    def __init__(self, journal, initial=()):
        self._j = journal
        self._jop = -1
        self._jseen = set()
        dict.__init__(self)
        for key, value in dict(initial).items():
            dict.__setitem__(self, key, _wrap(value, journal))

    def _record(self, key):
        journal = self._j
        if journal.entries is None:
            return
        if self._jop != journal.op_id:
            self._jop = journal.op_id
            self._jseen = set()
        if key not in self._jseen:
            self._jseen.add(key)
            journal.entries.append(
                ("dict", self, key, dict.get(self, key, _MISSING)))

    def __setitem__(self, key, value):
        self._record(key)
        dict.__setitem__(self, key, _wrap(value, self._j))

    def __delitem__(self, key):
        self._record(key)
        dict.__delitem__(self, key)

    def pop(self, key, *default):
        if key in self:
            self._record(key)
        return dict.pop(self, key, *default)

    def popitem(self):
        if not self:
            raise KeyError("popitem(): dictionary is empty")
        self._record(next(reversed(self)))
        return dict.popitem(self)

    def clear(self):
        for key in list(self):
            self._record(key)
        dict.clear(self)

    def update(self, *args, **kwargs):
        for key, value in dict(*args, **kwargs).items():
            self[key] = value

    def setdefault(self, key, default=None):
        if key not in self:
            self[key] = default
        return self[key]

    def __ior__(self, other):
        self.update(other)
        return self

    def __deepcopy__(self, memo):
        if id(self) in memo:
            return memo[id(self)]
        out = {}
        memo[id(self)] = out
        for key, value in self.items():
            out[key] = copy.deepcopy(value, memo)
        return out


class _JList(list):
    """list that journals a contents snapshot on first mutation per op."""

    __slots__ = ("_j", "_jop")

    def __init__(self, journal, initial=()):
        self._j = journal
        self._jop = -1
        list.__init__(self, [_wrap(value, journal) for value in initial])

    def _record(self):
        journal = self._j
        if journal.entries is None or self._jop == journal.op_id:
            return
        self._jop = journal.op_id
        journal.entries.append(("list", self, list(self)))

    def append(self, value):
        self._record()
        list.append(self, _wrap(value, self._j))

    def extend(self, values):
        self._record()
        list.extend(self, [_wrap(value, self._j) for value in values])

    def insert(self, index, value):
        self._record()
        list.insert(self, index, _wrap(value, self._j))

    def pop(self, index=-1):
        self._record()
        return list.pop(self, index)

    def remove(self, value):
        self._record()
        list.remove(self, value)

    def clear(self):
        self._record()
        list.clear(self)

    def __setitem__(self, index, value):
        self._record()
        if isinstance(index, slice):
            value = [_wrap(item, self._j) for item in value]
        else:
            value = _wrap(value, self._j)
        list.__setitem__(self, index, value)

    def __delitem__(self, index):
        self._record()
        list.__delitem__(self, index)

    def __iadd__(self, values):
        self.extend(values)
        return self

    def sort(self, **kwargs):
        self._record()
        list.sort(self, **kwargs)

    def reverse(self):
        self._record()
        list.reverse(self)

    def __deepcopy__(self, memo):
        if id(self) in memo:
            return memo[id(self)]
        out = []
        memo[id(self)] = out
        out.extend(copy.deepcopy(value, memo) for value in self)
        return out


def _rollback_journal(journal, mark):
    """Undo journal entries back to ``mark``, newest first."""
    entries = journal.entries
    while len(entries) > mark:
        entry = entries.pop()
        if entry[0] == "dict":
            _, target, key, old = entry
            if old is _MISSING:
                dict.pop(target, key, None)
            else:
                dict.__setitem__(target, key, old)
        else:
            _, target, saved = entry
            list.__setitem__(target, slice(None), saved)


class TokenLedger:
    """Emulated Phase 2 rollup accounting: SATD + BULL2 + vaults."""

    def __init__(self, genesis_block=0):
        # The autonomous tier cap, enforced at mint (supply_cap.py).
        # Genesis is the deployment block in a real system; the
        # emulation defaults to 0 and says so in its state.
        self._cap = SupplyCap(genesis_block)
        # The stake-coverage gate (stake_coverage.py): declared at
        # genesis or not at all, and the state says which -- a ledger
        # that never declares it is uncovered, never quietly covered.
        self._coverage = StakeCoverage()
        # The birth-proof regime (birth_proof.py): genesis-pinned
        # verifier keys or a stated opaque string, never a quiet mix.
        self._birth = BirthProofRegime()
        self._journal = _Journal()
        self._satd = _JDict(self._journal,
                            {a: 0 for a in sorted(RESERVED_ACCOUNTS)})
        self._bull2 = _JDict(self._journal)   # series -> {holder: units}
        self._vaults = _JDict(self._journal)  # vault_id -> record dict
        # Derived index for the one-lock-one-birth nullifier:
        # lock_proof_id -> vault_id of the FIRST vault born on it
        # (insertion order, exactly what the former full scan found).
        # Journaled like the vaults themselves, so an aborted
        # operation rolls the index back with the record; rebuilt
        # from the vault records in from_dict; never serialized.
        self._lock_index = _JDict(self._journal)
        # Pause / oracle rotation / adjudicated-theft halt, one
        # explicit machine (issuance_state.py).  The section 5.4
        # breaker is a state of it, not a boolean beside it.
        self._issuance = IssuanceState()
        # Pending forced-exit requests: vault_id -> {vault_id,
        # requester, requested_at, deadline}. At most one per vault.
        self._force_exits = _JDict(self._journal)
        # Latest attested timestamp seen in any accepted forced-exit
        # operation; forced-exit timestamps must never regress below
        # it. Caller-supplied in this emulation, not L1 block time.
        self._clock = 0
        # Remediation state (2026-12-17): BTC reserve vs pending SATD
        # fund fees; escrow backing for vaults settled on L1 without
        # a roll; socialised loss pool; secondary-holder forced
        # redemption queue clocked in Bitcoin block height.
        self._rem = _JDict(self._journal,
                           {"reserve_btc_sats": 0,
                            "escrow_obligation_cents": 0,
                            "escrow_assets_cents": 0, "global_loss_cents": 0,
                            "forced_redeem_queue": [], "next_request_id": 1})
        self._events = []         # append-only log of accepted operations
        self._replay_fast = False  # audit() sets this on its throwaway
        # replay ledger only; see _atomic.

    # -- internal helpers -------------------------------------------------

    def _atomic(self, fn):
        """Run fn(); on any rejection restore the exact prior state.

        The event log is append-only (``_log`` is its only writer and
        nothing mutates an existing event), so its snapshot is its
        length and rollback is a truncation -- measured round 37:
        deep-copying the whole log on every operation made building
        or replaying N vaults quadratic.  The dict/list containers
        (balances, vaults, forced exits, remediation) journal their
        mutations instead of being deep-copied -- measured round 38:
        deep-copying them on every operation made building N vaults
        through the public door quadratic too (~15 s at 1,000).
        The regime objects (issuance, cap, coverage, birth) are
        constant-size in the number of vaults and still get a plain
        deep copy.  In audit replay mode (``_replay_fast``) no
        snapshot is taken at all: ``audit`` discards the replay
        ledger on any failure, so a partially applied replay
        operation is never observable.
        """
        if getattr(self, "_replay_fast", False):
            return fn()
        journal = self._journal
        outermost = journal.entries is None
        if outermost:
            journal.entries = []
        journal.op_id += 1
        mark = len(journal.entries)
        events_len = len(self._events)
        backup = (copy.deepcopy(self._issuance), self._clock,
                  copy.deepcopy(self._cap), copy.deepcopy(self._coverage),
                  copy.deepcopy(self._birth))
        try:
            result = fn()
        except Exception:
            _rollback_journal(journal, mark)
            (self._issuance, self._clock, self._cap,
             self._coverage, self._birth) = backup
            del self._events[events_len:]
            if outermost:
                journal.entries = None
            raise
        if outermost:
            journal.entries = None
        return result

    def _log(self, event_type, **fields):
        event = {"seq": len(self._events), "type": event_type}
        event.update(fields)
        self._events.append(event)
        return event

    def _credit_satd(self, account, amount):
        if amount:
            self._satd[account] = self._satd.get(account, 0) + amount

    def _debit_satd(self, account, amount):
        balance = self._satd.get(account, 0)
        if balance < amount:
            raise TokenLedgerError(
                f"insufficient SATD balance for {account!r}: "
                f"{balance} < {amount}")
        if account in RESERVED_ACCOUNTS:
            self._satd[account] = balance - amount
        elif balance == amount:
            self._satd.pop(account, None)
        else:
            self._satd[account] = balance - amount

    def _vault(self, vault_id):
        _check_id(vault_id, "vault_id")
        vault = self._vaults.get(vault_id)
        if vault is None:
            raise TokenLedgerError(f"unknown vault {vault_id!r}")
        return vault

    def _advance_clock(self, timestamp, what):
        """Validate an attested timestamp against the monotonic clock.

        Rejects a timestamp earlier than the latest one seen in any
        accepted forced-exit operation. On acceptance the clock moves
        to ``timestamp``; ``_atomic`` restores it if the operation is
        rejected for any other reason, so a rejected operation never
        moves the clock.
        """
        _check_timestamp(timestamp, what)
        if timestamp < self._clock:
            raise TokenLedgerError(
                f"{what} {timestamp} regresses below the latest "
                f"attested timestamp {self._clock}; forced-exit "
                "timestamps must be non-decreasing")
        self._clock = timestamp
        return timestamp

    def _split_fee(self, fee_cents, fund_share_bps, supply_for_target):
        """Return (to_fund, to_sink); parts sum exactly to the fee.

        The fund share is floored and the remainder goes to the sink.
        If the fund is already at/above its 10.5% target (against
        ``supply_for_target``), the whole fee goes to the sink.
        """
        if fee_cents == 0:
            return 0, 0
        target = _ceil_div(supply_for_target * FUND_TARGET_BPS, 10_000)
        if self._satd[INSURANCE_FUND_ACCOUNT] >= target:
            return 0, fee_cents
        to_fund = fee_cents * fund_share_bps // 10_000
        return to_fund, fee_cents - to_fund

    def _charge_fee(self, vault, kind, fee_cents, fund_share_bps,
                    supply_for_target):
        """Mint/redeem SATD fee: fund share, then keeper/oracle pools.

        The sink remainder splits 60/40 keeper/oracle, which at the
        50% fund share is exactly 30%/20% of the whole fee (AUD-14).
        Stability fees never pass through here: they are pre-funded
        BTC buffer claims, not SATD. ``vault`` may be None (escrow
        and forced redemptions have no single vault).
        """
        if kind not in ("mint", "redeem"):
            raise TokenLedgerError(f"unknown SATD fee kind {kind!r}")
        to_fund, to_sink = self._split_fee(
            fee_cents, fund_share_bps, supply_for_target)
        keeper = to_sink * 6_000 // 10_000
        oracle = to_sink - keeper
        self._credit_satd(INSURANCE_FUND_ACCOUNT, to_fund)
        self._credit_satd(KEEPER_POOL_ACCOUNT, keeper)
        self._credit_satd(ORACLE_POOL_ACCOUNT, oracle)
        if vault is not None:
            vault["fee_sink_protocol_cents"] += to_sink
            vault["fee_sink_keeper_cents"] += keeper
            vault["fee_sink_oracle_cents"] += oracle
            vault["fees"].append({
                "kind": kind, "fee_cents": fee_cents,
                "to_insurance_fund_cents": to_fund,
                "to_fee_sink_cents": to_sink,
                "to_keeper_pool_cents": keeper,
                "to_oracle_pool_cents": oracle})
        return to_fund, to_sink

    def _release_buffer(self, vault, to_holder=False):
        remaining = vault["stability_buffer_remaining_cents"]
        if to_holder:
            vault["stability_buffer_to_holder_cents"] += remaining
        else:
            vault["stability_buffer_refunded_cents"] += remaining
        vault["stability_buffer_remaining_cents"] = 0
        return remaining

    def _total_obligations_cents(self):
        return (sum(v["mint_cents"] - v["redeemed_cents"]
                    for v in self._vaults.values()
                    if v["state"] in (VAULT_ACTIVE, VAULT_DEFAULTED))
                + self._rem["escrow_obligation_cents"])

    def _take_global_loss(self, gross_cents):
        """This redemption's pro-rata share of the socialised loss.

        Share = ceil(loss * gross / obligations before), deducted
        from the pool, so order cannot change who bears the loss
        beyond one cent of rounding: redeeming a healthy vault does
        not escape a loss booked from a settled one (A-01/F-10).
        """
        loss = self._rem["global_loss_cents"]
        obligations = self._total_obligations_cents()
        if not loss or not obligations or not gross_cents:
            return 0
        share = min(loss, _ceil_div(loss * gross_cents, obligations))
        self._rem["global_loss_cents"] -= share
        return share

    def _burn_bull2_series(self, vault):
        """Burn every unit of the vault's BULL2 series; record claims."""
        holders = self._bull2.get(vault["vault_id"], {})
        claims = {holder: units for holder, units in sorted(holders.items())
                  if units > 0}
        self._bull2[vault["vault_id"]] = {}
        vault["bull2_settlement_claims"] = claims
        return claims

    def _new_vault_record(self, vault_id, user, hp_of_record, mint_cents,
                          mint_fee_bps, mint_fee_cents, lock_proof_id,
                          rolled_from=None, stability_bps_annual=300,
                          stability_cycle_days=7,
                          stability_buffer_cents=0, oracle_set_id=None,
                          birth_proof=None):
        return {
            "vault_id": vault_id,
            "user": user,
            "hp_of_record": hp_of_record,
            "mint_cents": mint_cents,
            "mint_fee_bps": mint_fee_bps,
            "mint_fee_cents": mint_fee_cents,
            "lock_proof_id": lock_proof_id,
            "state": VAULT_ACTIVE,
            "redeemed_cents": 0,
            "redeem_fees_cents": 0,
            "stability_days_accrued": 0,
            "stability_fees_cents": 0,
            "haircut_bps": 0,
            "insurance_drawn_cents": 0,
            "fee_sink_hp_claimable_cents": 0,
            "fee_sink_distributed_to_hp_cents": 0,
            "fee_sink_protocol_cents": 0,
            "fee_sink_keeper_cents": 0,
            "fee_sink_oracle_cents": 0,
            "stability_bps_annual": stability_bps_annual,
            "stability_cycle_days": stability_cycle_days,
            "stability_buffer_initial_cents": stability_buffer_cents,
            "stability_buffer_remaining_cents": stability_buffer_cents,
            "stability_buffer_refunded_cents": 0,
            "stability_buffer_to_holder_cents": 0,
            "stability_fund_claim_cents": 0,
            "activation_seq": len(self._events),
            "bull2_leg_distribution_cents": None,
            "escrow_obligation_cents": 0,
            "bull2_issued_units": mint_cents,
            "bull2_settlement_claims": None,
            # The set this vault was created with; existing vaults
            # keep it across rotations (spec section 5.1).  None is
            # the undeclared regime, stated.
            "oracle_set_id": oracle_set_id,
            # The verified certificate summary, or None in the stated
            # undeclared regime (birth_proof.py).
            "birth_proof": birth_proof,
            "rolled_from": rolled_from,
            "rolled_to": None,
            "close_reason": None,
            "fees": [],
        }

    # -- read-only views ----------------------------------------------------

    def satd_balance(self, account):
        _check_id(account, "account")
        return self._satd.get(account, 0)

    def bull2_balance(self, series, account):
        _check_id(series, "series")
        _check_id(account, "account")
        return self._bull2.get(series, {}).get(account, 0)

    def satd_supply(self):
        return sum(self._satd.values())

    def bull2_supply(self, series):
        _check_id(series, "series")
        return sum(self._bull2.get(series, {}).values())

    def fund_balance(self):
        return self._satd[INSURANCE_FUND_ACCOUNT]

    def fund_target_cents(self, supply=None):
        if supply is None:
            supply = self.satd_supply()
        return _ceil_div(supply * FUND_TARGET_BPS, 10_000)

    def fund_at_target(self):
        return self.fund_balance() >= self.fund_target_cents()

    def fee_sink_balance(self):
        """Keeper + oracle pools (the old orphan sink, now allocated)."""
        return (self._satd[FEE_SINK_ACCOUNT]
                + self._satd[KEEPER_POOL_ACCOUNT]
                + self._satd[ORACLE_POOL_ACCOUNT])

    def remediation_state(self):
        return copy.deepcopy(self._rem)

    def fund_status(self):
        """Pending SATD fees vs BTC reserve (AUD-14 unit separation)."""
        supply = self.satd_supply()
        pending = self.fund_balance()
        return {"pending_satd_fees_cents": pending,
                "reserve_btc_sats": self._rem["reserve_btc_sats"],
                "sweep_due": pending * 10_000 > supply * PENDING_FUND_SWEEP_BPS,
                "pending_cap_bps_of_supply": PENDING_FUND_SWEEP_BPS}

    def fee_sink_claimable_cents(self, vault_id):
        """Stability-fee sink share claimable by the vault's HP."""
        return self._vault(vault_id)["fee_sink_hp_claimable_cents"]

    def fee_sink_protocol_cents(self, vault_id):
        """Undistributed mint/redeem sink share recorded on a vault."""
        return self._vault(vault_id)["fee_sink_protocol_cents"]

    def fee_sink_claimable_for_account(self, account):
        """Total HP-claimable sink balance of an account, all vaults.

        Only vaults where ``account`` is ``hp_of_record`` count;
        holding BULL2 confers no claim.
        """
        _check_account(account)
        return sum(vault["fee_sink_hp_claimable_cents"]
                   for vault in self._vaults.values()
                   if vault["hp_of_record"] == account)

    @property
    def breaker_active(self):
        return self._issuance.breaker_active

    def issuance_state(self):
        """The pause/rotation/halt machine, whole (issuance_state.py)."""
        state = self._issuance.to_dict()
        state["next_event_seq"] = self._issuance.last_event_seq + 1
        state["breaker_active"] = self._issuance.breaker_active
        return state

    def vault_record(self, vault_id):
        return copy.deepcopy(self._vault(vault_id))

    def force_exit_request(self, vault_id):
        """Pending forced-exit request for a vault, or None.

        Raises on an unknown vault, mirroring ``vault_record``.
        """
        self._vault(vault_id)
        pending = self._force_exits.get(vault_id)
        return copy.deepcopy(pending) if pending is not None else None

    def vault_ids(self):
        return sorted(self._vaults)

    def events(self):
        return copy.deepcopy(self._events)

    def _verified_coverage(self):
        return hasattr(self._coverage, "commit_verified")

    @staticmethod
    def _evidence(bond_evidence):
        keys = {"tribunal_blocks", "bond_price_cents",
                "bond_price_attested_at"}
        if not isinstance(bond_evidence, dict) or not (
                keys <= set(bond_evidence)
                <= keys | {"bond_observed_at"}):
            raise TokenLedgerError(
                "bond_evidence must carry exactly tribunal_blocks, "
                "bond_price_cents and bond_price_attested_at, plus at "
                "most the bond_observed_at instant the tribunal chain "
                "was read at (verified_bonds.py, two clocks); no bond "
                "number rides in beside the evidence")
        return (bond_evidence["tribunal_blocks"],
                bond_evidence["bond_price_cents"],
                bond_evidence["bond_price_attested_at"],
                bond_evidence.get("bond_observed_at"))

    def _coverage_gate(self, coverage, bond_evidence):
        """Which regime stands, and whether these inputs are its own.

        Returns True where a charge must be derived.  Undeclared:
        coverage or evidence is decoration.  Attested (the named
        regime): evidence is refused, never quietly ignored.
        Verified: fresh tribunal evidence or no birth -- a typed or
        remembered bond authorizes nothing."""
        if not self._coverage.required:
            if coverage is not None or bond_evidence is not None:
                raise TokenLedgerError(
                    "coverage supplied to a ledger that never declared "
                    "the stake-coverage regime; uncovered is stated, "
                    "never dressed up")
            return False
        if coverage is None:
            if bond_evidence is not None:
                raise TokenLedgerError(
                    "bond evidence without the coverage it stands "
                    "behind is decoration")
            return None     # booking refuses; preview says None
        if isinstance(coverage, dict):
            for field in ("shard_id", "attestation_id"):
                if field in coverage:
                    _check_id(coverage[field], field)
        if self._verified_coverage() and bond_evidence is None:
            raise TokenLedgerError(
                "verified stake coverage is required: a birth presents "
                "fresh tribunal evidence (bond_evidence) from which "
                "the engine re-derives the bonds, or it does not "
                "happen; no attested or remembered bond number is "
                "charged here")
        if not self._verified_coverage() and bond_evidence is not None:
            raise TokenLedgerError(
                "bond evidence supplied to the attested coverage "
                "regime; declare verified stake coverage at genesis "
                "or do not dress attested numbers as verified")
        return True

    def _commit_coverage(self, vault_id, mint_cents, buffer_cents,
                         cycle_days, coverage, bond_evidence=None):
        """The second mint gate, or the honest absence of one."""
        gate = self._coverage_gate(coverage, bond_evidence)
        if gate is False:
            return None
        if gate is None:
            raise TokenLedgerError(
                "stake coverage is required: a mint names its shard, "
                "a dated price attestation and a liability end, or it "
                "does not happen")
        try:
            if self._verified_coverage():
                return self._coverage.commit_verified(
                    vault_id, mint_cents, buffer_cents, cycle_days,
                    coverage, *self._evidence(bond_evidence))
            return self._coverage.commit(vault_id, mint_cents, buffer_cents,
                                         cycle_days, coverage)
        except CoverageRefused as exc:
            raise TokenLedgerError(str(exc)) from exc

    @staticmethod
    def _coverage_commitment(charged, coverage):
        """The certificate's coverage: the gate's derived record
        plus the attested now, or None where no regime stands."""
        if charged is None:
            return None
        base = {k: v for k, v in charged.items()
                if k != "verified_bonds"}
        return {**base, "judges": list(charged["judges"]),
                "attested_now": coverage["attested_now"]}

    @staticmethod
    def _bond_commitment(charged):
        """The v4 certificate's bond set: derived, hashed, or None
        where the named attested regime (or none) stands."""
        if not charged or "verified_bonds" not in charged:
            return None
        record = {k: copy.deepcopy(v) for k, v
                  in charged["verified_bonds"].items()
                  if k != "emulation"}
        record["commitment"] = verified_bond_set_commitment(record)
        return record

    def birth_commitments(self, vault_id, mint_cents,
                          stability_buffer_cents,
                          stability_cycle_days, coverage,
                          bond_evidence=None):
        """What a birth-certificate signer must sign, coverage and bonds.

        Derived from this ledger's standing gate state -- and, under
        the verified regime, whole from the presented tribunal
        evidence -- no state moved; booking derives again in the
        same atomic step and refuses any certificate whose records
        are not that derivation, so this preview is a convenience
        for honest signers, never a promise.  Both None where
        coverage was never declared or none is offered (a required
        regime then refuses the booking itself); ``verified_bonds``
        None, in the signed body, where the attested regime stands.
        """
        if not self._coverage_gate(coverage, bond_evidence):
            return {"coverage": None, "verified_bonds": None}
        try:
            if self._verified_coverage():
                record = self._coverage.derive_verified(
                    vault_id, mint_cents, stability_buffer_cents,
                    stability_cycle_days, coverage,
                    *self._evidence(bond_evidence))
            else:
                record = self._coverage.derive(
                    vault_id, mint_cents, stability_buffer_cents,
                    stability_cycle_days, coverage)
        except CoverageRefused as exc:
            raise TokenLedgerError(str(exc)) from exc
        return {"coverage": self._coverage_commitment(record, coverage),
                "verified_bonds": self._bond_commitment(record)}

    def birth_coverage_commitment(self, vault_id, mint_cents,
                                  stability_buffer_cents,
                                  stability_cycle_days, coverage,
                                  bond_evidence=None):
        """The coverage half of birth_commitments (v3 callers).

        Under the verified regime it still demands the evidence:
        there is no preview of a charge against remembered bonds."""
        return self.birth_commitments(
            vault_id, mint_cents, stability_buffer_cents,
            stability_cycle_days, coverage, bond_evidence)["coverage"]

    def _check_birth(self, lock_proof_id, lock_proof, expected):
        """One lock, one birth; and under the regime, no opaque door.

        The nullifier is unconditional and read from the ledger itself,
        so a renamed vault, a second minter or a roll onto the
        predecessor's own lock are refused by the same scan.  Regime
        declared: the certificate the engine re-derives, or nothing.
        Never declared: a certificate is refused too, so no caller can
        dress an opaque ledger in verified clothing."""
        holder = self._lock_index.get(lock_proof_id)
        if holder is not None:
            raise TokenLedgerError(
                f"lock proof {lock_proof_id!r} already birthed vault "
                f"{holder!r}; one lock backs one supply, "
                "whatever the second vault is called")
        if not self._birth.required:
            if lock_proof is not None:
                raise TokenLedgerError(
                    "lock proof supplied to a ledger that never declared "
                    "the birth-proof regime; opaque is stated, never "
                    "dressed up")
            return None
        if lock_proof is None:
            raise TokenLedgerError(
                "the birth-proof regime is declared: an opaque "
                "lock_proof_id births nothing -- present the "
                "genesis-pinned verifier's certificate over exactly "
                "this birth, or do not birth")
        try:
            return self._birth.verify(lock_proof, expected)
        except BirthProofRefused as exc:
            raise TokenLedgerError(str(exc)) from exc

    # -- vault activation (the only mint path) ------------------------------

    def activate_vault(self, vault_id, user, hp_of_record, mint_cents,
                       lock_proof_id, mint_fee_bps=MINT_FEE_BPS,
                       stability_bps_annual=STABILITY_FEE_BPS_ANNUAL,
                       stability_cycle_days=7,
                       stability_buffer_cents=None, coverage=None,
                       oracle_set_id=None, lock_proof=None,
                       bond_evidence=None):
        """Mint SATD + BULL2 against a funded L1 lock.

        Under the genesis birth-proof regime ``lock_proof`` is the
        pinned verifier's certificate, re-derived and bound to this
        exact resolved birth (birth_proof.py), and an opaque
        ``lock_proof_id`` alone births nothing.  Undeclared, the id
        is a stated opaque attestation string.  Either way one lock
        proof births once, and vault ids are single-use forever.
        """
        def op():
            _check_id(vault_id, "vault_id")
            _check_account(user, "user")
            _check_account(hp_of_record, "hp_of_record")
            _check_amount(mint_cents, "mint_cents")
            _check_id(lock_proof_id, "lock_proof_id")
            _check_bps(mint_fee_bps, "mint_fee_bps", high=9_999)
            if oracle_set_id is not None:
                _check_id(oracle_set_id, "oracle_set_id")
            try:
                issuing_set = self._issuance.check_issuance(
                    "mint", oracle_set_id)
            except IssuanceRefused as exc:
                raise TokenLedgerError(str(exc)) from exc
            if vault_id in self._vaults:
                raise TokenLedgerError(
                    f"vault {vault_id!r} already exists; vault ids are "
                    "single-use and a vault can never mint twice")
            # AUD-16, wired: total supply (system accounts included;
            # a mint raises it by exactly mint_cents, fee and all)
            # never passes the autonomous tier. Rolls, redemptions,
            # transfers and closes are never gated -- the cap stops
            # births, it never strands holders. This is the tier gate
            # only; the stake-coverage gate below is the second, and
            # a mint under the declared regime must pass both.
            if not self._cap.can_mint(self.satd_supply(), mint_cents):
                raise TokenLedgerError(
                    f"supply cap: {self.satd_supply()} + {mint_cents} "
                    f"cents passes tier {self._cap.tier}'s "
                    f"{self._cap.cap_cents}; tiers advance only on a "
                    f"clean clock, never by signature")
            fee_cents = mint_cents * mint_fee_bps // 10_000
            if fee_cents >= mint_cents:
                raise TokenLedgerError("mint fee would consume the mint")
            _check_bps(stability_bps_annual, "stability_bps_annual")
            if not isinstance(stability_cycle_days, int) or \
                    isinstance(stability_cycle_days, bool) or \
                    not 1 <= stability_cycle_days <= 36_500:
                raise TokenLedgerError("stability_cycle_days must be a "
                                       "positive integer")
            # AUD-01: the issuer pre-funds the cycle's stability fee
            # in BTC with the lock (cents here are its entry-price
            # value; the satoshi amount is fixed, see simulate.py
            # cet_payout_sats). No SATD balance is ever billed, so
            # 1 SATD = $1 and full redemption survive. The rate is
            # negotiated per cycle; 300 bps is a reference default.
            required = _ceil_div(mint_cents * stability_bps_annual
                                 * stability_cycle_days, 10_000 * 365)
            buffer = required if stability_buffer_cents is None \
                else _check_amount(stability_buffer_cents,
                                   "stability_buffer_cents", allow_zero=True)
            if buffer < required:
                raise TokenLedgerError(
                    f"stability buffer {buffer} underfunds the cycle: "
                    f"{required} cents required at "
                    f"{stability_bps_annual} bps for "
                    f"{stability_cycle_days} days")
            # Coverage first, in the same atomic step: the v3
            # certificate is checked against the record this gate
            # just derived from standing state, and any refusal
            # below rolls the charge back whole.
            charged = self._commit_coverage(
                vault_id, mint_cents, buffer, stability_cycle_days,
                coverage, bond_evidence)
            verified = self._check_birth(lock_proof_id, lock_proof, {
                "kind": "mint", "vault_id": vault_id,
                "old_vault_id": None, "user": user,
                "hp_of_record": hp_of_record, "mint_cents": mint_cents,
                "mint_fee_bps": mint_fee_bps,
                "outpoint": lock_proof_id,
                "stability_bps_annual": stability_bps_annual,
                "stability_cycle_days": stability_cycle_days,
                "stability_buffer_cents": buffer,
                "oracle_set_id": issuing_set,
                "oracle_epoch": self._issuance.oracle_epoch,
                "coverage": self._coverage_commitment(charged,
                                                       coverage),
                "verified_bonds": self._bond_commitment(charged)})
            vault = self._new_vault_record(
                vault_id, user, hp_of_record, mint_cents, mint_fee_bps,
                fee_cents, lock_proof_id,
                stability_bps_annual=stability_bps_annual,
                stability_cycle_days=stability_cycle_days,
                stability_buffer_cents=buffer,
                oracle_set_id=issuing_set, birth_proof=verified)
            self._vaults[vault_id] = vault
            self._lock_index.setdefault(lock_proof_id, vault_id)
            # The tracked container stores its own wrapped copy of
            # the record; rebind so the fee charge below mutates the
            # stored record, not the local one.
            vault = self._vaults[vault_id]
            self._credit_satd(user, mint_cents - fee_cents)
            to_fund, to_sink = self._charge_fee(
                vault, "mint", fee_cents, FUND_SHARE_MINT_REDEEM_BPS,
                supply_for_target=self.satd_supply() + fee_cents)
            self._bull2[vault_id] = {hp_of_record: mint_cents}
            self._log("activate_vault", vault_id=vault_id, user=user,
                      hp_of_record=hp_of_record, mint_cents=mint_cents,
                      lock_proof_id=lock_proof_id,
                      mint_fee_bps=mint_fee_bps,
                      stability_bps_annual=stability_bps_annual,
                      stability_cycle_days=stability_cycle_days,
                      stability_buffer_cents=stability_buffer_cents,
                      coverage=copy.deepcopy(coverage),
                      oracle_set_id=oracle_set_id,
                      lock_proof=copy.deepcopy(lock_proof),
                      bond_evidence=copy.deepcopy(bond_evidence))
            record = copy.deepcopy(vault)
            record["stake_coverage"] = charged
            record["mint_fee_to_insurance_fund_cents"] = to_fund
            record["mint_fee_to_fee_sink_cents"] = to_sink
            return record
        return self._atomic(op)

    # -- transfers ------------------------------------------------------------

    def transfer_satd(self, from_account, to_account, amount_cents):
        def op():
            _check_account(from_account, "from_account")
            _check_account(to_account, "to_account")
            _check_amount(amount_cents)
            if from_account == to_account:
                raise TokenLedgerError("self-transfer is rejected")
            self._debit_satd(from_account, amount_cents)
            self._credit_satd(to_account, amount_cents)
            self._log("transfer_satd", from_account=from_account,
                      to_account=to_account, amount_cents=amount_cents)
            return {"from_account": from_account, "to_account": to_account,
                    "amount_cents": amount_cents}
        return self._atomic(op)

    def transfer_bull2(self, series, from_account, to_account, amount_units):
        """Move BULL2 units. Never moves hp_of_record or obligations."""
        def op():
            _check_id(series, "series")
            _check_account(from_account, "from_account")
            _check_account(to_account, "to_account")
            _check_amount(amount_units, "amount_units")
            if from_account == to_account:
                raise TokenLedgerError("self-transfer is rejected")
            vault = self._vaults.get(series)
            if vault is None:
                raise TokenLedgerError(f"unknown BULL2 series {series!r}")
            holders = self._bull2.setdefault(series, {})
            balance = holders.get(from_account, 0)
            if balance < amount_units:
                raise TokenLedgerError(
                    f"insufficient BULL2 balance for {from_account!r} "
                    f"in series {series!r}: {balance} < {amount_units}")
            if balance == amount_units:
                holders.pop(from_account, None)
            else:
                holders[from_account] = balance - amount_units
            holders[to_account] = holders.get(to_account, 0) + amount_units
            self._log("transfer_bull2", series=series,
                      from_account=from_account, to_account=to_account,
                      amount_units=amount_units)
            return {"series": series, "from_account": from_account,
                    "to_account": to_account, "amount_units": amount_units,
                    "hp_of_record": vault["hp_of_record"]}
        return self._atomic(op)

    # -- redeem / close ---------------------------------------------------------

    def redeem(self, vault_id, holder, amount_cents):
        """Burn SATD against one ACTIVE or DEFAULTED vault.

        The redeem fee (10 bps of the gross amount, rounded up so
        slicing can never reduce it; see ``_redeem_fee_cents``) is taken
        from the burned amount and split 50% fund / remainder sink;
        the net claim is ``amount - fee``, reduced by the vault's
        haircut (ceil) if it defaulted. Partial redeems are allowed;
        when cumulative gross redeemed reaches ``M`` the vault closes
        and its BULL2 series is burned with per-holder claims recorded.
        A redeem that closes the vault also clears any pending
        forced-exit request (sequencer inclusion made it moot); a
        partial redeem leaves the request pending.
        """
        def op():
            vault = self._vault(vault_id)
            _check_account(holder, "holder")
            _check_amount(amount_cents)
            if vault["state"] not in (VAULT_ACTIVE, VAULT_DEFAULTED):
                raise TokenLedgerError(
                    f"redeem needs an ACTIVE or DEFAULTED vault, not "
                    f"{vault['state']}")
            remaining = vault["mint_cents"] - vault["redeemed_cents"]
            if amount_cents > remaining:
                raise TokenLedgerError(
                    f"redeem amount {amount_cents} exceeds the vault's "
                    f"remaining notional {remaining}")
            if self._satd.get(holder, 0) < amount_cents:
                raise TokenLedgerError(
                    f"insufficient SATD balance for {holder!r}: "
                    f"{self._satd.get(holder, 0)} < {amount_cents}")
            fee_cents = _redeem_fee_cents(amount_cents)
            self._debit_satd(holder, amount_cents)
            to_fund, to_sink = self._charge_fee(
                vault, "redeem", fee_cents, FUND_SHARE_MINT_REDEEM_BPS,
                supply_for_target=self.satd_supply() + fee_cents)
            gross_claim = amount_cents - fee_cents
            haircut_cents = _ceil_div(
                gross_claim * vault["haircut_bps"], 10_000)
            global_loss = self._take_global_loss(amount_cents)
            vault["redeemed_cents"] += amount_cents
            vault["redeem_fees_cents"] += fee_cents
            claims = None
            if vault["redeemed_cents"] == vault["mint_cents"]:
                vault["state"] = VAULT_CLOSED
                vault["close_reason"] = "redeemed"
                self._release_buffer(vault)
                claims = self._burn_bull2_series(vault)
                self._force_exits.pop(vault_id, None)
            self._log("redeem", vault_id=vault_id, holder=holder,
                      amount_cents=amount_cents)
            return {
                "vault_id": vault_id, "holder": holder,
                "amount_cents": amount_cents, "fee_cents": fee_cents,
                "fee_to_insurance_fund_cents": to_fund,
                "fee_to_fee_sink_cents": to_sink,
                "haircut_cents": haircut_cents,
                "global_loss_cents": global_loss,
                "net_claim_cents": max(0, gross_claim - haircut_cents
                                       - global_loss),
                "vault_state": vault["state"],
                "bull2_settlement_claims": claims,
            }
        return self._atomic(op)

    def close_vault(self, vault_id, presenter, reason):
        """Non-redeem exit (maturity/manual): presenter burns the rest.

        The presenter burns the remaining gross notional
        ``M - redeemed`` with no redeem fee (the Phase 1 ledger's
        maturity settle is likewise fee-free). The net claim is the
        burned amount reduced by any recorded haircut (ceil). The
        BULL2 series is burned and holder claims are recorded, so
        closing never strands BULL2 holders. A roll to a successor
        vault is ``roll_vault``, which burns no SATD. Closing clears
        any pending forced-exit request for the vault.
        """
        def op():
            vault = self._vault(vault_id)
            _check_account(presenter, "presenter")
            if reason not in CLOSE_REASONS:
                raise TokenLedgerError(
                    f"close reason must be one of {sorted(CLOSE_REASONS)}, "
                    f"not {reason!r}")
            if vault["state"] not in (VAULT_ACTIVE, VAULT_DEFAULTED):
                raise TokenLedgerError(
                    f"close needs an ACTIVE or DEFAULTED vault, not "
                    f"{vault['state']}")
            remaining = vault["mint_cents"] - vault["redeemed_cents"]
            if self._satd.get(presenter, 0) < remaining:
                raise TokenLedgerError(
                    f"presenter {presenter!r} must burn the remaining "
                    f"{remaining} cents but holds "
                    f"{self._satd.get(presenter, 0)}")
            self._debit_satd(presenter, remaining)
            haircut_cents = _ceil_div(
                remaining * vault["haircut_bps"], 10_000)
            global_loss = self._take_global_loss(remaining)
            vault["redeemed_cents"] = vault["mint_cents"]
            vault["state"] = VAULT_CLOSED
            vault["close_reason"] = reason
            self._release_buffer(vault)
            claims = self._burn_bull2_series(vault)
            self._force_exits.pop(vault_id, None)
            self._log("close_vault", vault_id=vault_id,
                      presenter=presenter, reason=reason)
            return {
                "vault_id": vault_id, "presenter": presenter,
                "reason": reason, "burned_cents": remaining,
                "fee_cents": 0, "haircut_cents": haircut_cents,
                "global_loss_cents": global_loss,
                "net_claim_cents": max(0, remaining - haircut_cents
                                       - global_loss),
                "vault_state": vault["state"],
                "bull2_settlement_claims": claims,
            }
        return self._atomic(op)

    def roll_vault(self, old_vault_id, new_vault_id, lock_proof_id,
                   new_hp_of_record=None, stability_bps_annual=None,
                   stability_cycle_days=None, stability_buffer_cents=None,
                   coverage=None, oracle_set_id=None, lock_proof=None,
                   bond_evidence=None):
        """Roll an ACTIVE vault into a successor with the same ``M``.

        SATD is untouched (supply unchanged, balances unchanged) and
        no roll fee is charged -- the roll fee reading is open (spec
        section 11.7), recorded explicitly on the result. The old
        BULL2 series is burned with holder claims recorded; the new
        series is issued 1:1 to the successor's hedge provider of
        record (the old one unless ``new_hp_of_record`` is given).
        The successor needs its own attested funded-lock id. A pending
        forced-exit request transfers to the successor with the same
        requester, ``requested_at``, and deadline: a roll must not
        defeat or reset the escape window.
        """
        def op():
            old = self._vault(old_vault_id)
            _check_id(new_vault_id, "new_vault_id")
            _check_id(lock_proof_id, "lock_proof_id")
            hp = old["hp_of_record"] if new_hp_of_record is None \
                else _check_account(new_hp_of_record, "new_hp_of_record")
            if old["state"] != VAULT_ACTIVE:
                raise TokenLedgerError(
                    f"roll needs an ACTIVE vault, not {old['state']}")
            if new_vault_id in self._vaults:
                raise TokenLedgerError(
                    f"vault {new_vault_id!r} already exists; vault ids "
                    "are single-use")
            # The successor is a new vault: the breaker never blocks
            # a roll (section 5.4 pauses minting only), a failed set
            # and an adjudicated theft do, and the successor names
            # the current set, never its predecessor's retired one.
            if oracle_set_id is not None:
                _check_id(oracle_set_id, "oracle_set_id")
            try:
                issuing_set = self._issuance.check_issuance(
                    "roll", oracle_set_id)
            except IssuanceRefused as exc:
                raise TokenLedgerError(str(exc)) from exc
            claims = self._burn_bull2_series(old)
            self._release_buffer(old)
            old["state"] = VAULT_ROLLED
            old["close_reason"] = "rolled"
            old["rolled_to"] = new_vault_id
            cycle_days = old["stability_cycle_days"] \
                if stability_cycle_days is None else stability_cycle_days
            bps = old["stability_bps_annual"] \
                if stability_bps_annual is None else stability_bps_annual
            _check_bps(bps, "stability_bps_annual")
            # The successor cycle was never validated here: a negative
            # cycle rolled happily with a negative pre-funded buffer
            # (reproduced 2026-12-17), and would have shortened a
            # coverage liability to before the vault was born.
            if not isinstance(cycle_days, int) or \
                    isinstance(cycle_days, bool) or \
                    not 1 <= cycle_days <= 36_500:
                raise TokenLedgerError("stability_cycle_days must be a "
                                       "positive integer")
            required = _ceil_div(old["mint_cents"] * bps
                                 * cycle_days, 10_000 * 365)
            buffer = required if stability_buffer_cents is None \
                else _check_amount(stability_buffer_cents,
                                   "stability_buffer_cents", allow_zero=True)
            if buffer < required:
                raise TokenLedgerError(
                    f"successor stability buffer {buffer} underfunds "
                    f"the cycle: {required} required; a roll with no "
                    "pre-funded fee does not happen")
            # A roll is a birth with the same M and a new price: after
            # a fall the successor lock holds more satoshis, so it is
            # charged beside its predecessor, whose charge stands
            # until its liability has passed (stake_coverage.py).
            charged = self._commit_coverage(
                new_vault_id, old["mint_cents"], buffer, cycle_days,
                coverage, bond_evidence)
            verified = self._check_birth(lock_proof_id, lock_proof, {
                "kind": "roll", "vault_id": new_vault_id,
                "old_vault_id": old_vault_id, "user": old["user"],
                "hp_of_record": hp, "mint_cents": old["mint_cents"],
                "mint_fee_bps": 0,   # a roll charges no mint fee
                "outpoint": lock_proof_id,
                "stability_bps_annual": bps,
                "stability_cycle_days": cycle_days,
                "stability_buffer_cents": buffer,
                "oracle_set_id": issuing_set,
                "oracle_epoch": self._issuance.oracle_epoch,
                "coverage": self._coverage_commitment(charged,
                                                       coverage),
                "verified_bonds": self._bond_commitment(charged)})
            new = self._new_vault_record(
                new_vault_id, old["user"], hp, old["mint_cents"],
                mint_fee_bps=0, mint_fee_cents=0,
                lock_proof_id=lock_proof_id, rolled_from=old_vault_id,
                stability_bps_annual=bps,
                stability_cycle_days=cycle_days,
                stability_buffer_cents=buffer,
                oracle_set_id=issuing_set, birth_proof=verified)
            self._vaults[new_vault_id] = new
            self._lock_index.setdefault(lock_proof_id, new_vault_id)
            self._bull2[new_vault_id] = {hp: old["mint_cents"]}
            pending = self._force_exits.pop(old_vault_id, None)
            if pending is not None:
                pending["vault_id"] = new_vault_id
                self._force_exits[new_vault_id] = pending
            self._log("roll_vault", old_vault_id=old_vault_id,
                      new_vault_id=new_vault_id,
                      lock_proof_id=lock_proof_id,
                      new_hp_of_record=new_hp_of_record,
                      stability_bps_annual=stability_bps_annual,
                      stability_cycle_days=stability_cycle_days,
                      stability_buffer_cents=stability_buffer_cents,
                      coverage=copy.deepcopy(coverage),
                      oracle_set_id=oracle_set_id,
                      lock_proof=copy.deepcopy(lock_proof),
                      bond_evidence=copy.deepcopy(bond_evidence))
            return {
                "old_vault_id": old_vault_id,
                "stake_coverage": charged,
                "new_vault_id": new_vault_id,
                "mint_cents": old["mint_cents"],
                "hp_of_record": hp,
                "fee_charged_cents": 0,
                "fee_note": ROLL_FEE_NOTE,
                "bull2_settlement_claims": claims,
                "force_exit_transferred": pending is not None,
                "new_vault": copy.deepcopy(new),
            }
        return self._atomic(op)

    # -- forced exit (spec section 9: the L1 escape) -------------------------

    def request_force_exit(self, vault_id, requester, requested_at):
        """Record a forced-exit request; opens the 7-day window.

        Only the vault's user (the DLC party) can request: SATD
        holders who are not the vault user hold fungible SATD and
        have no claim on this vault's leg. The request does not
        freeze the vault -- redeems, rolls, and closes proceed as
        usual while the window runs. ``requested_at`` is an attested
        timestamp (caller-supplied in this emulation, not L1 block
        time) and must not regress below the ledger clock.
        """
        def op():
            vault = self._vault(vault_id)
            _check_account(requester, "requester")
            self._advance_clock(requested_at, "requested_at")
            if vault["state"] not in (VAULT_ACTIVE, VAULT_DEFAULTED):
                raise TokenLedgerError(
                    f"forced exit needs an ACTIVE or DEFAULTED vault, "
                    f"not {vault['state']}")
            if requester != vault["user"]:
                raise TokenLedgerError(
                    f"only the vault user {vault['user']!r} can "
                    f"force-exit vault {vault_id!r}, not {requester!r}")
            if vault_id in self._force_exits:
                raise TokenLedgerError(
                    f"vault {vault_id!r} already has a pending "
                    "forced-exit request")
            if requested_at > MAX_TIMESTAMP - FORCE_EXIT_WINDOW_SECONDS:
                raise TokenLedgerError(
                    "requested_at is too close to the timestamp bound: "
                    "the 7-day deadline would be unrepresentable and "
                    "the request could never execute")
            deadline = requested_at + FORCE_EXIT_WINDOW_SECONDS
            self._force_exits[vault_id] = {
                "vault_id": vault_id,
                "requester": requester,
                "requested_at": requested_at,
                "deadline": deadline,
            }
            self._log("request_force_exit", vault_id=vault_id,
                      requester=requester, requested_at=requested_at)
            return {"vault_id": vault_id, "requester": requester,
                    "requested_at": requested_at, "deadline": deadline,
                    "window_seconds": FORCE_EXIT_WINDOW_SECONDS}
        return self._atomic(op)

    def cancel_force_exit(self, vault_id, requester, cancelled_at):
        """Cancel a pending forced-exit request.

        Only the requester (the vault user) can cancel. After a
        cancel, a fresh request is allowed and opens a new window.
        """
        def op():
            self._vault(vault_id)
            _check_account(requester, "requester")
            self._advance_clock(cancelled_at, "cancelled_at")
            pending = self._force_exits.get(vault_id)
            if pending is None:
                raise TokenLedgerError(
                    f"vault {vault_id!r} has no pending forced-exit "
                    "request to cancel")
            if requester != pending["requester"]:
                raise TokenLedgerError(
                    f"only the requester {pending['requester']!r} can "
                    f"cancel the forced exit of vault {vault_id!r}, "
                    f"not {requester!r}")
            if cancelled_at < pending["requested_at"]:
                raise TokenLedgerError(
                    f"cancelled_at {cancelled_at} precedes the "
                    f"request at {pending['requested_at']}")
            del self._force_exits[vault_id]
            self._log("cancel_force_exit", vault_id=vault_id,
                      requester=requester, cancelled_at=cancelled_at)
            return {"vault_id": vault_id, "requester": requester,
                    "requested_at": pending["requested_at"],
                    "deadline": pending["deadline"],
                    "cancelled_at": cancelled_at}
        return self._atomic(op)

    def execute_force_exit(self, vault_id, requester, executed_at):
        """Execute a pending forced exit once the window has elapsed.

        Economics are identical to a full redeem of the remaining
        gross notional, so forced exit is never a fee dodge: the
        requester burns the remaining ``M - redeemed``, the redeem
        fee is split fund/sink as usual, and the net claim is
        reduced by any recorded haircut (ceil). The vault closes
        with ``close_reason = "force_exit"`` and its BULL2 series is
        burned with holder claims recorded. This records the exit
        claim only: the BTC payout still needs the oracle
        attestation and the L1 DLC settlement.
        """
        def op():
            vault = self._vault(vault_id)
            _check_account(requester, "requester")
            self._advance_clock(executed_at, "executed_at")
            pending = self._force_exits.get(vault_id)
            if pending is None:
                raise TokenLedgerError(
                    f"vault {vault_id!r} has no pending forced-exit "
                    "request to execute")
            if requester != pending["requester"] \
                    or requester != vault["user"]:
                raise TokenLedgerError(
                    f"only the requester {pending['requester']!r} "
                    f"(the vault user) can execute the forced exit "
                    f"of vault {vault_id!r}, not {requester!r}")
            if executed_at < pending["deadline"]:
                raise TokenLedgerError(
                    f"forced-exit window for vault {vault_id!r} runs "
                    f"until {pending['deadline']}; cannot execute at "
                    f"{executed_at}")
            if vault["state"] not in (VAULT_ACTIVE, VAULT_DEFAULTED):
                raise TokenLedgerError(
                    f"forced exit needs an ACTIVE or DEFAULTED vault, "
                    f"not {vault['state']}")
            remaining = vault["mint_cents"] - vault["redeemed_cents"]
            if self._satd.get(requester, 0) < remaining:
                raise TokenLedgerError(
                    f"insufficient SATD balance for {requester!r}: "
                    f"{self._satd.get(requester, 0)} < {remaining} "
                    "(the remaining gross notional must be burned)")
            fee_cents = _redeem_fee_cents(remaining)
            self._debit_satd(requester, remaining)
            to_fund, to_sink = self._charge_fee(
                vault, "redeem", fee_cents, FUND_SHARE_MINT_REDEEM_BPS,
                supply_for_target=self.satd_supply() + fee_cents)
            gross_claim = remaining - fee_cents
            haircut_cents = _ceil_div(
                gross_claim * vault["haircut_bps"], 10_000)
            global_loss = self._take_global_loss(remaining)
            self._release_buffer(vault)
            vault["redeemed_cents"] = vault["mint_cents"]
            vault["redeem_fees_cents"] += fee_cents
            vault["state"] = VAULT_CLOSED
            vault["close_reason"] = "force_exit"
            claims = self._burn_bull2_series(vault)
            del self._force_exits[vault_id]
            self._log("execute_force_exit", vault_id=vault_id,
                      requester=requester, executed_at=executed_at)
            return {
                "vault_id": vault_id, "requester": requester,
                "burned_cents": remaining, "fee_cents": fee_cents,
                "fee_to_insurance_fund_cents": to_fund,
                "fee_to_fee_sink_cents": to_sink,
                "haircut_cents": haircut_cents,
                "global_loss_cents": global_loss,
                "net_claim_cents": max(0, gross_claim - haircut_cents
                                       - global_loss),
                "vault_state": vault["state"],
                "close_reason": vault["close_reason"],
                "bull2_settlement_claims": claims,
                "requested_at": pending["requested_at"],
                "deadline": pending["deadline"],
                "executed_at": executed_at,
                "note": FORCE_EXIT_NOTE,
            }
        return self._atomic(op)

    # -- insurance fund, haircut, stability fee -------------------------------

    def apply_haircut(self, vault_id, haircut_bps, fund_draw_cents=0):
        """Gap default: optional fund draw, then a pro-rata haircut.

        Moves an ACTIVE vault to DEFAULTED. The fund draw (if any) is
        burned from the fund account and recorded; ``haircut_bps`` is
        the residual shortfall share the caller computed after the
        draw, applied ceil-rounded to every subsequent redeem/close
        claim on this vault. A vault defaults at most once.
        """
        def op():
            vault = self._vault(vault_id)
            _check_bps(haircut_bps, "haircut_bps")
            _check_amount(fund_draw_cents, "fund_draw_cents",
                          allow_zero=True)
            if vault["state"] != VAULT_ACTIVE:
                raise TokenLedgerError(
                    f"haircut needs an ACTIVE vault, not {vault['state']}")
            if fund_draw_cents > self.fund_balance():
                raise TokenLedgerError(
                    f"fund draw {fund_draw_cents} exceeds the insurance "
                    f"fund balance {self.fund_balance()}")
            if fund_draw_cents:
                self._debit_satd(INSURANCE_FUND_ACCOUNT, fund_draw_cents)
                vault["insurance_drawn_cents"] += fund_draw_cents
            self._cap.mark_adverse()  # a default is never a clean clock
            vault["haircut_bps"] = haircut_bps
            self._release_buffer(vault, to_holder=True)
            vault["state"] = VAULT_DEFAULTED
            self._log("apply_haircut", vault_id=vault_id,
                      haircut_bps=haircut_bps,
                      fund_draw_cents=fund_draw_cents)
            return {"vault_id": vault_id, "haircut_bps": haircut_bps,
                    "fund_draw_cents": fund_draw_cents,
                    "fund_balance_cents": self.fund_balance(),
                    "vault_state": vault["state"]}
        return self._atomic(op)

    def draw_insurance(self, vault_id, amount_cents):
        """Burn SATD from the fund for a DEFAULTED vault's shortfall."""
        def op():
            vault = self._vault(vault_id)
            _check_amount(amount_cents)
            if vault["state"] != VAULT_DEFAULTED:
                raise TokenLedgerError(
                    "insurance draws only on a DEFAULTED vault, not "
                    f"{vault['state']}")
            if amount_cents > self.fund_balance():
                raise TokenLedgerError(
                    f"draw {amount_cents} exceeds the insurance fund "
                    f"balance {self.fund_balance()}")
            self._debit_satd(INSURANCE_FUND_ACCOUNT, amount_cents)
            self._cap.mark_adverse()
            vault["insurance_drawn_cents"] += amount_cents
            self._log("draw_insurance", vault_id=vault_id,
                      amount_cents=amount_cents)
            return {"vault_id": vault_id, "amount_cents": amount_cents,
                    "fund_balance_cents": self.fund_balance(),
                    "insurance_drawn_cents":
                        vault["insurance_drawn_cents"]}
        return self._atomic(op)

    def accrue_stability_fee(self, vault_id, days):
        """Charge the stability fee for ``days`` whole days.

        Mirrors prototype/cli/ledger.py: 300 bps annual on ``M``,
        computed cumulatively over all accrued days (floored once)
        minus what was already charged, so repeated small accruals
        cannot drift or double-charge. The Phase 1 ledger has no
        balances and only records the fee; here the payer is the
        vault's user (the fee is the user's cost of the hedge) and
        the split is 20% insurance fund / 80% fee sink. The sink
        share is the hedge provider's pay (whitepaper section 7.4):
        it is recorded as claimable by the vault's ``hp_of_record``
        (the whole fee once the fund is at target and its share
        redirects to the sink) and paid out by ``claim_fee_sink``.
        Insufficient user balance rejects atomically; the days are
        not recorded as accrued.
        """
        def op():
            vault = self._vault(vault_id)
            if not isinstance(days, int) or isinstance(days, bool) \
                    or days <= 0 or days > 36_500:
                raise TokenLedgerError(
                    f"days must be a positive integer of at most "
                    f"36500, not {days!r}")
            if vault["state"] != VAULT_ACTIVE:
                raise TokenLedgerError(
                    "stability fee accrues only on an ACTIVE vault, "
                    f"not {vault['state']}")
            total_days = vault["stability_days_accrued"] + days
            if total_days > vault["stability_cycle_days"]:
                raise TokenLedgerError(
                    f"cycle is {vault['stability_cycle_days']} days; "
                    f"{total_days} accrued days would bill time no "
                    "buffer was pre-funded for -- roll or settle")
            cumulative = (vault["mint_cents"]
                          * vault["stability_bps_annual"]
                          * total_days // (10_000 * 365))
            fee_cents = cumulative - vault["stability_fees_cents"]
            payer = "prefunded_buffer"
            if fee_cents > vault["stability_buffer_remaining_cents"]:
                raise TokenLedgerError("stability buffer exhausted")
            vault["stability_buffer_remaining_cents"] -= fee_cents
            to_fund = fee_cents * FUND_SHARE_STABILITY_BPS // 10_000
            to_sink = fee_cents - to_fund
            vault["stability_fund_claim_cents"] += to_fund
            vault["fee_sink_hp_claimable_cents"] += to_sink
            vault["fees"].append({
                "kind": "stability", "fee_cents": fee_cents,
                "to_insurance_fund_cents": to_fund,
                "to_fee_sink_cents": to_sink,
                "source": "prefunded_btc_buffer"})
            vault["stability_days_accrued"] = total_days
            vault["stability_fees_cents"] += fee_cents
            self._log("accrue_stability_fee", vault_id=vault_id, days=days)
            return {"vault_id": vault_id, "days": days,
                    "fee_cents": fee_cents, "payer": payer,
                    "fee_to_insurance_fund_cents": to_fund,
                    "fee_to_fee_sink_cents": to_sink,
                    "fee_sink_hp_claimable_increment_cents": to_sink,
                    "fee_sink_hp_claimable_cents":
                        vault["fee_sink_hp_claimable_cents"],
                    "stability_days_accrued": total_days}
        return self._atomic(op)

    # -- fee-sink distribution to the hedge provider ------------------------

    def claim_fee_sink(self, vault_id, claimant):
        """Pay a vault's claimable stability-fee sink share to its HP.

        The stability fee is the hedge provider's pay (whitepaper
        section 7.4), so the sink share accrued on a vault belongs
        to that vault's ``hp_of_record`` -- never to BULL2 holders:
        transferring BULL2 does not move the entitlement. The claim
        moves the full claimable amount from the fee sink to the
        claimant, conserves supply, and works in every vault state
        (ACTIVE, DEFAULTED, CLOSED, ROLLED) and while the circuit
        breaker is active: an HP can claim after close or roll, and
        a roll successor's entitlement is its own -- the old vault's
        claimable stays with the old HP even if the successor has a
        different one. The mint/redeem sink share is not claimable
        here: the spec names no recipient for it, so it remains
        undistributed protocol balance in the sink. Rejection
        (unknown vault, reserved or wrong claimant, zero claimable)
        is atomic.
        """
        def op():
            vault = self._vault(vault_id)
            _check_account(claimant, "claimant")
            if claimant != vault["hp_of_record"]:
                raise TokenLedgerError(
                    f"only the vault's hp_of_record "
                    f"{vault['hp_of_record']!r} can claim its fee-sink "
                    f"share, not {claimant!r} (BULL2 holders have no "
                    "claim on it)")
            amount = vault["fee_sink_hp_claimable_cents"]
            if amount == 0:
                raise TokenLedgerError(
                    f"vault {vault_id!r} has no claimable fee-sink "
                    "balance")
            # BTC buffer claim, not SATD: supply and balances do
            # not move; the L1 payout is outside this emulation.
            pass
            vault["fee_sink_hp_claimable_cents"] = 0
            vault["fee_sink_distributed_to_hp_cents"] += amount
            self._log("claim_fee_sink", vault_id=vault_id,
                      claimant=claimant)
            return {"vault_id": vault_id, "claimant": claimant,
                    "amount_cents": amount,
                    "fee_sink_balance_cents": self.fee_sink_balance(),
                    "fee_sink_hp_claimable_cents": 0,
                    "fee_sink_distributed_to_hp_cents":
                        vault["fee_sink_distributed_to_hp_cents"],
                    "fee_sink_protocol_cents":
                        vault["fee_sink_protocol_cents"],
                    "satd_moved_cents": 0,
                    "paid_from": "prefunded_btc_buffer"}
        return self._atomic(op)

    # -- L1 settlement escrow, socialised loss, fund sweep, queue --------
    # Audit remediation 2026-12-17. Emulation boundary, stated once:
    # these operations book attested L1 facts (proof ids) and make the
    # accounting executable; they do not verify Bitcoin transactions.
    # The L1 design they require is CET legs paying ESCROW addresses,
    # never the original user / hp_of_record personally.

    def _buffer_settlement_record(self, vault, disposition):
        """Validate one presigned CET's buffer satoshis, value them.

        The satoshis are the authority and the cents are a valuation:
        each leg is floored at the attested price, exactly as the
        holder and hedge-provider legs already enter these books, so
        no cent is created and the under-four-cents flooring
        residual is named in the record instead of distributed to
        whoever rounded best.  Conservation is in satoshis, where
        the coins are -- the entry-price cents the buffer was sized
        at do not survive a price move and are closed by name, not
        forced to equal a later valuation.  A disposition that does
        not conserve the buffer, pay the fund its stated share of
        the paid part, or subordinate the buffer to the network fee
        before the holder is a divergent CET and books nothing.
        Prior accrual refuses too: a presigned split was signed
        before any day accrued and cannot know the claims accrual
        booked, so reconciling the two by netting would invent
        which satoshis were earned; the wired bridge path never
        accrues, and accrual against a presigned set is a named
        incompatibility, not a silent adjustment.
        """
        fields = {"buffer_sats", "hp_fee_sats", "fund_fee_sats",
                  "holder_sats", "network_fee_sats_from_buffer",
                  "network_fee_sats", "price_cents_per_btc"}
        if not isinstance(disposition, dict) \
                or set(disposition) != fields or any(
                    not isinstance(disposition[f], int)
                    or isinstance(disposition[f], bool)
                    for f in fields):
            raise TokenLedgerError(
                "a buffer settlement is exactly the presigned "
                "disposition's satoshi legs and attested price, "
                "integers shaped exactly")
        sats_fields = fields - {"price_cents_per_btc"}
        price = disposition["price_cents_per_btc"]
        if any(not 0 <= disposition[f] <= 2_100_000_000_000_000
               for f in sats_fields) or price <= 0 \
                or price.bit_length() > 64:
            raise TokenLedgerError(
                "buffer satoshis are bounded by the coins that can "
                "exist and the attested price is a positive u64; "
                "a hostile integer is refused by bound")
        paid = disposition["hp_fee_sats"] + disposition["fund_fee_sats"]
        if paid + disposition["holder_sats"] \
                + disposition["network_fee_sats_from_buffer"] \
                != disposition["buffer_sats"] \
                or disposition["fund_fee_sats"] \
                != paid * FUND_SHARE_STABILITY_BPS // 10_000 \
                or disposition["network_fee_sats_from_buffer"] \
                > disposition["network_fee_sats"] \
                or (disposition["holder_sats"] > 0
                    and disposition["network_fee_sats_from_buffer"]
                    != disposition["network_fee_sats"]):
            raise TokenLedgerError(
                "divergent CET buffer: the legs do not conserve the "
                "buffer satoshis, the fund does not hold its stated "
                "share of the paid part, or the holder took buffer "
                "the network fee had not been paid from")
        if vault["stability_fees_cents"]:
            raise TokenLedgerError(
                "this vault accrued stability fees against its "
                "buffer, and a split presigned before those days "
                "cannot say which satoshis the accrual earned; "
                "accrual and a presigned set do not reconcile by "
                "netting, and nothing is booked")
        # A defaulted vault is still compellable, and its haircut
        # already released the entry cents to the holder by the old
        # inference.  The satoshis are known now, so that inference
        # is reversed by name rather than left beside the coins it
        # guessed at -- or worse, refused, stranding a live exit.
        # Any other buffer book is one this record cannot explain.
        initial = vault["stability_buffer_initial_cents"]
        prior = {"to_holder_cents":
                     vault["stability_buffer_to_holder_cents"],
                 "refunded_cents":
                     vault["stability_buffer_refunded_cents"]}
        if vault["stability_buffer_remaining_cents"] == initial \
                and not any(prior.values()):
            prior = {"to_holder_cents": 0, "refunded_cents": 0}
        elif vault["stability_buffer_remaining_cents"] or \
                sum(prior.values()) != initial:
            raise TokenLedgerError(
                "this vault's buffer cents are neither whole nor a "
                "prior release of the whole buffer; a presigned "
                "disposition does not reconcile books it cannot "
                "explain")
        cents = {name: disposition[f] * price // 10 ** 8
                 for name, f in (
                     ("hp_fee_cents", "hp_fee_sats"),
                     ("fund_fee_cents", "fund_fee_sats"),
                     ("holder_cents", "holder_sats"),
                     ("network_fee_from_buffer_cents",
                      "network_fee_sats_from_buffer"))}
        if any(c > MAX_AMOUNT_CENTS for c in cents.values()):
            raise TokenLedgerError(
                "the buffer's valuation at the attested price is "
                "past the books' amount bound; no leg is booked "
                "larger than the ledger can name")
        return {**disposition, **cents,
                "entry_buffer_cents_closed":
                    vault["stability_buffer_initial_cents"],
                "rounding_residual_cents":
                    disposition["buffer_sats"] * price // 10 ** 8
                    - sum(cents.values()),
                "prior_buffer_cents_reversed": prior,
                "paid_in": "presigned_cet_satoshis"}

    def _buffer_recovery_record(self, vault, observation, remaining,
                                holder_leg_cents, hp_leg_cents):
        """Validate one bounded recovery's coins; attribute nothing.

        RECOVERY_BUFFER_DECISION.md (bridge).  The recovery
        transaction is observed whole -- lock, holder escrow, at
        most one hedge-provider output, network fee -- but the
        buffer was never segregated in the one-coin lock and no
        fund output exists, so which satoshis were the buffer is
        unobservable, not merely unknown to this code: the same
        outputs fit the buffer in any destination or split among
        them.  Fail closed is therefore not refusing holders the
        remainder (the door exists for theft remainders) and not a
        waterfall convention dressed as a reading; it is creating
        NO claim from the buffer.  The un-accrued entry cents close
        unattributed by name, a prior haircut release of them to
        the holder is reversed by name rather than left beside
        coins it guessed at, and the observed outputs are booked
        only as themselves -- the cent legs the caller passes must
        be exactly those satoshis at the attested price, holder
        capped at the remaining notional, so the observation and
        the books cannot tell two stories.

        Prior accrual is exact, neither erased nor paid twice.
        Accrued days and cents are facts already booked; the
        still-open hedge-provider and fund claims they created are
        moved whole into this record as unresolved and taken out
        of the claimable books, because the lock that pre-funded
        them was spent unsegregated -- leaving them claimable
        would pay, from no named coins, claims the
        hedge-provider output may already have paid, and deleting
        them would confiscate earned fees by accounting.  An
        amount already claimed before the spend stays distributed;
        only what was open is frozen.  Releasing an unresolved
        claim needs a recovery/tribunal rule that names its coins,
        which this slice does not invent.  Buffer cents the
        invariant below cannot explain refuse whole.
        """
        fields = {"buffer_sats", "total_sats", "holder_escrow_sats",
                  "hp_output_sats", "network_fee_sats",
                  "price_cents_per_btc"}
        if not isinstance(observation, dict) \
                or set(observation) != fields or any(
                    not isinstance(observation[f], int)
                    or isinstance(observation[f], bool)
                    for f in fields):
            raise TokenLedgerError(
                "a buffer recovery is exactly the observed lock, "
                "outputs, fee and attested price, integers shaped "
                "exactly")
        price = observation["price_cents_per_btc"]
        if any(not 0 <= observation[f] <= 2_100_000_000_000_000
               for f in fields - {"price_cents_per_btc"}) \
                or price <= 0 or price.bit_length() > 64:
            raise TokenLedgerError(
                "recovery satoshis are bounded by the coins that "
                "can exist and the attested price is a positive "
                "u64; a hostile integer is refused by bound")
        if observation["holder_escrow_sats"] \
                + observation["hp_output_sats"] \
                + observation["network_fee_sats"] \
                != observation["total_sats"] \
                or not observation["total_sats"] \
                or not observation["holder_escrow_sats"] \
                or observation["buffer_sats"] > observation["total_sats"] \
                or holder_leg_cents != min(
                    remaining,
                    observation["holder_escrow_sats"] * price // 10 ** 8) \
                or hp_leg_cents != observation["hp_output_sats"] \
                * price // 10 ** 8:
            raise TokenLedgerError(
                "divergent recovery: the outputs and fee do not "
                "conserve the lock, the buffer is past the lock, "
                "nothing reached holder escrow, or the cent legs "
                "are not the observed satoshis at the attested "
                "price; nothing is booked")
        prior = {"to_holder_cents":
                     vault["stability_buffer_to_holder_cents"],
                 "refunded_cents":
                     vault["stability_buffer_refunded_cents"]}
        unresolved = {
            "hp_claimable_cents": vault["fee_sink_hp_claimable_cents"],
            "fund_claim_cents": vault["stability_fund_claim_cents"]}
        if vault["stability_buffer_initial_cents"] != (
                vault["stability_fees_cents"]
                + vault["stability_buffer_remaining_cents"]
                + sum(prior.values())) \
                or sum(unresolved.values()) > vault["stability_fees_cents"]:
            raise TokenLedgerError(
                "this vault's buffer cents are not its accrued "
                "fees, what remains and a prior release, or its "
                "open fee claims exceed what accrued; a recovery "
                "does not close books it cannot explain")
        valuation = observation["buffer_sats"] * price // 10 ** 8
        if valuation > MAX_AMOUNT_CENTS:
            raise TokenLedgerError(
                "the buffer's valuation at the attested price is "
                "past the books' amount bound; no record names "
                "more than the ledger can name")
        return {**observation,
                "attribution": "unobservable_unsegregated_lock",
                "buffer_valuation_cents": valuation,
                "entry_buffer_cents_closed":
                    vault["stability_buffer_initial_cents"],
                "unattributed_buffer_cents":
                    vault["stability_buffer_remaining_cents"]
                    + sum(prior.values()),
                "prior_buffer_cents_reversed": prior,
                "accrued_days": vault["stability_days_accrued"],
                "accrued_fees_cents": vault["stability_fees_cents"],
                "unresolved_accrued_claims_cents": unresolved,
                "claims_created_cents": 0,
                "paid_in": "observed_recovery_satoshis"}

    def record_l1_settlement_without_roll(self, vault_id, holder_leg_cents,
                                          hp_leg_cents, proof_id,
                                          buffer_settlement=None,
                                          buffer_recovery=None):
        """Book a vault settled on L1 with no successor (A-01).

        SATD is not stranded and not unbacked: the remaining notional
        becomes an escrow obligation backed by the holder leg, any
        shortfall enters the socialised loss pool every later
        redemption bears pro-rata, and the HP leg is distributed to
        BULL2 holders of record -- hp_of_record receives only its own
        holder share, so selling BULL2 and walking away cannot keep
        the leg (AUD-05; BULL2 is a single-cycle claim on a locked
        leg, with no uncapped top-up obligation to abandon).

        ``buffer_settlement`` is the presigned CET's own buffer
        disposition in satoshis (the bridge re-derives it from the
        transaction it verified byte for byte; this engine still
        verifies no chain).  Present, the satoshis decide: the
        hedge provider's buffer fee was paid on chain to the hedge
        provider, so it is distributed, never claimable again and
        never part of the BULL2 leg the caller passes; the fund's
        share and the holder's subordinated remainder are booked
        at what the CET actually paid them, valued at the attested
        price, whatever the sign of the loss -- a quantization
        loss at a core step no longer releases to the holder a
        buffer the CET paid elsewhere, and a tail with no booked
        loss no longer invents hedge-provider and fund claims on
        coins the holder holds.  Absent is the attested recovery
        door and every event written before this record existed:
        no presigned split is known there, so the old inference
        from the loss stands exactly as written, because replaying
        history under a new rule would prove nothing about the
        chain.  ``buffer_recovery`` is the wired recovery door
        since RECOVERY_BUFFER_DECISION.md: the observed coins,
        the buffer closed unattributed because an unsegregated
        lock cannot say where it went, prior accrual frozen exact
        and unresolved, and no claim created -- the inference
        above now survives only in events written before either
        record, and in a direct attested caller who presents
        neither (this engine still verifies no chain; the wired
        bridge always presents one).  Both records at once is two
        stories about one buffer, refused.
        """
        def op():
            vault = self._vault(vault_id)
            _check_amount(holder_leg_cents, "holder_leg_cents", allow_zero=True)
            _check_amount(hp_leg_cents, "hp_leg_cents", allow_zero=True)
            _check_id(proof_id, "proof_id")
            if vault["state"] not in (VAULT_ACTIVE, VAULT_DEFAULTED):
                raise TokenLedgerError(f"settlement needs an open vault, "
                                       f"not {vault['state']}")
            remaining = vault["mint_cents"] - vault["redeemed_cents"]
            loss = max(0, remaining - holder_leg_cents)
            claims = self._burn_bull2_series(vault)
            total_units = sum(claims.values())
            dist = {}
            if total_units and hp_leg_cents:
                dist = {h: hp_leg_cents * u // total_units
                        for h, u in claims.items()}
                dust = hp_leg_cents - sum(dist.values())
                for h in sorted(dist)[:dust]:
                    dist[h] += 1
            vault["bull2_leg_distribution_cents"] = dist
            if buffer_settlement is not None and buffer_recovery is not None:
                raise TokenLedgerError(
                    "a settlement is presigned or recovered, never "
                    "both; two buffer records are two stories")
            buffer_record = recovery_record = None
            if buffer_recovery is not None:
                recovery_record = self._buffer_recovery_record(
                    vault, buffer_recovery, remaining,
                    holder_leg_cents, hp_leg_cents)
                vault["stability_buffer_recovery"] = recovery_record
                prior = recovery_record["prior_buffer_cents_reversed"]
                vault["stability_buffer_to_holder_cents"] -= \
                    prior["to_holder_cents"]
                vault["stability_buffer_refunded_cents"] -= \
                    prior["refunded_cents"]
                vault["stability_buffer_remaining_cents"] = 0
                # Open accrued claims live in the record now,
                # unresolved; claimable books hold only claims
                # with named coins behind them.
                vault["fee_sink_hp_claimable_cents"] = 0
                vault["stability_fund_claim_cents"] = 0
            elif buffer_settlement is not None:
                buffer_record = self._buffer_settlement_record(
                    vault, buffer_settlement)
                vault["stability_buffer_settlement"] = buffer_record
                prior = buffer_record["prior_buffer_cents_reversed"]
                vault["stability_buffer_to_holder_cents"] -= \
                    prior["to_holder_cents"]
                vault["stability_buffer_refunded_cents"] -= \
                    prior["refunded_cents"]
                vault["fee_sink_distributed_to_hp_cents"] += \
                    buffer_record["hp_fee_cents"]
                vault["stability_fund_claim_cents"] += \
                    buffer_record["fund_fee_cents"]
                vault["stability_buffer_to_holder_cents"] += \
                    buffer_record["holder_cents"]
                vault["stability_buffer_remaining_cents"] = 0
            elif loss:
                self._release_buffer(vault, to_holder=True)
            else:
                buf = vault["stability_buffer_remaining_cents"]
                fund = buf * FUND_SHARE_STABILITY_BPS // 10_000
                vault["stability_fund_claim_cents"] += fund
                vault["fee_sink_hp_claimable_cents"] += buf - fund
                vault["stability_buffer_remaining_cents"] = 0
            vault["state"] = VAULT_CLOSED
            vault["close_reason"] = "l1_settlement_escrow"
            vault["escrow_obligation_cents"] = remaining
            self._force_exits.pop(vault_id, None)
            self._rem["escrow_obligation_cents"] += remaining
            self._rem["escrow_assets_cents"] += holder_leg_cents
            self._rem["global_loss_cents"] += loss
            if loss:
                self._cap.mark_adverse()
            extra = ({"buffer_settlement": buffer_settlement}
                     if buffer_settlement is not None else
                     {"buffer_recovery": buffer_recovery}
                     if buffer_recovery is not None else {})
            self._log("record_l1_settlement_without_roll", vault_id=vault_id,
                      holder_leg_cents=holder_leg_cents,
                      hp_leg_cents=hp_leg_cents, proof_id=proof_id,
                      **extra)
            result = {"vault_id": vault_id,
                      "escrow_obligation_cents": remaining,
                      "holder_leg_cents": holder_leg_cents,
                      "global_loss_added_cents": loss,
                      "bull2_leg_distribution_cents": dist,
                      "bull2_settlement_claims": claims}
            if buffer_record is not None:
                result["buffer_settlement"] = buffer_record
            if recovery_record is not None:
                result["buffer_recovery"] = recovery_record
            return result
        return self._atomic(op)

    def redeem_escrow(self, holder, amount_cents):
        """Any holder burns SATD against escrow backing, pro-rata loss."""
        def op():
            _check_account(holder, "holder"); _check_amount(amount_cents)
            if amount_cents > self._rem["escrow_obligation_cents"]:
                raise TokenLedgerError("amount exceeds escrow obligation")
            loss = self._take_global_loss(amount_cents)
            fee = _redeem_fee_cents(amount_cents)
            self._debit_satd(holder, amount_cents)
            to_fund, to_sink = self._charge_fee(
                None, "redeem", fee, FUND_SHARE_MINT_REDEEM_BPS,
                self.satd_supply() + fee)
            self._rem["escrow_obligation_cents"] -= amount_cents
            self._rem["escrow_assets_cents"] = max(
                0, self._rem["escrow_assets_cents"] - (amount_cents - loss))
            self._log("redeem_escrow", holder=holder, amount_cents=amount_cents)
            return {"holder": holder, "amount_cents": amount_cents,
                    "fee_cents": fee, "global_loss_cents": loss,
                    "net_claim_cents": max(0, amount_cents - fee - loss)}
        return self._atomic(op)

    def sweep_fund_to_btc(self, amount_cents, btc_price_cents, proof_id):
        """Burn pending SATD fund fees into the BTC reserve (AUD-14).

        Permissionless in design; here the price and L1 proof are
        attested inputs. The reserve is satoshis and never shares a
        unit with the token it insures.
        """
        def op():
            _check_amount(amount_cents); _check_id(proof_id, "proof_id")
            if not isinstance(btc_price_cents, int) or btc_price_cents <= 0:
                raise TokenLedgerError("btc_price_cents must be a positive int")
            if amount_cents > self.fund_balance():
                raise TokenLedgerError("sweep exceeds pending fund fees")
            sats = amount_cents * 10 ** 8 // btc_price_cents
            self._debit_satd(INSURANCE_FUND_ACCOUNT, amount_cents)
            self._rem["reserve_btc_sats"] += sats
            self._log("sweep_fund_to_btc", amount_cents=amount_cents,
                      btc_price_cents=btc_price_cents, proof_id=proof_id)
            return {"swept_cents": amount_cents, "reserve_btc_sats_added": sats,
                    **self.fund_status()}
        return self._atomic(op)

    def record_fund_coin_sweep(self, coins, reserve_sats, fee_sats,
                               proof_id):
        """Book presigned fund coins swept into the BTC reserve.

        FUND_SWEEP_DECISION.md (bridge).  A compelled CET pays the
        fund's fifth of the paid buffer as its own L1 output, and
        ``record_l1_settlement_without_roll`` books that as a
        sats-paid claim -- ``stability_fund_claim_cents``, the
        coin's valuation at the attested price, never pending SATD,
        so ``sweep_fund_to_btc`` above can never touch it: measured
        before this method, the canonical vault's 116-satoshi fund
        coin and 11-cent claim sat beside a reserve of zero and a
        pending balance of zero, with no operation in the system
        that could move either.  This is that operation's books.
        The wired bridge verifies the consolidation on the chain
        (the exact fund-leg coins its log derived, one reserve
        output committed to that set, a capped fee); this engine
        still verifies no chain, so what it refuses is everything
        its own books can judge: a coin is one vault's presigned
        fund leg at exactly the satoshis its buffer record paid,
        its claim still open whole, never swept before, one coin
        per vault and per outpoint, in outpoint order, bounded --
        and the satoshis conserve, coins are the reserve output
        plus the network fee to the satoshi, the reserve positive.
        A recovery vault has no presigned fund coin and its frozen
        unresolved accrual is not a coin: presenting either here
        refuses by name, because a sweep releases nothing a
        tribunal has not named.  A legacy settlement, a tail that
        paid the fund nothing, and a claim the books cannot explain
        refuse the same way.  The claim cents close whole whatever
        the fee ate -- cents were a valuation of the coin, the
        satoshis are the authority, and the fee is named in
        satoshis in the event -- so a coin whose valuation floored
        to zero cents still sweeps its real satoshis.  No SATD
        moves; the reserve gains exactly the output that exists.
        """
        def op():
            _check_id(proof_id, "proof_id")
            if not isinstance(coins, list) or \
                    not 1 <= len(coins) <= MAX_FUND_COINS_PER_SWEEP or \
                    any(not isinstance(c, dict) or
                        set(c) != {"vault_id", "outpoint", "sats"}
                        for c in coins):
                raise TokenLedgerError(
                    "a fund sweep is one to "
                    f"{MAX_FUND_COINS_PER_SWEEP} coins, each exactly "
                    "a vault, an outpoint and its satoshis")
            for c in coins:
                _check_id(c["vault_id"], "vault_id")
                _check_id(c["outpoint"], "outpoint")
                if not isinstance(c["sats"], int) or \
                        isinstance(c["sats"], bool) or \
                        not 1 <= c["sats"] <= 2_100_000_000_000_000:
                    raise TokenLedgerError(
                        "fund coin satoshis are positive and bounded "
                        "by the coins that can exist; a hostile "
                        "integer is refused by bound")
            if [c["outpoint"] for c in coins] != \
                    sorted({c["outpoint"] for c in coins}) or \
                    len({c["vault_id"] for c in coins}) != len(coins):
                raise TokenLedgerError(
                    "fund coins are distinct outpoints in outpoint "
                    "order, one coin per vault: a repeated coin "
                    "swept twice in one record is a double sweep "
                    "wearing one name")
            if any(not isinstance(x, int) or isinstance(x, bool)
                   for x in (reserve_sats, fee_sats)) or \
                    not 1 <= reserve_sats <= 2_100_000_000_000_000 or \
                    not 0 <= fee_sats <= 2_100_000_000_000_000 or \
                    sum(c["sats"] for c in coins) != \
                    reserve_sats + fee_sats:
                raise TokenLedgerError(
                    "a fund sweep conserves to the satoshi: the "
                    "coins are a positive reserve output plus the "
                    "network fee, bounded, or nothing is booked -- "
                    "a reserve larger than the coins invents "
                    "satoshis and a fee that eats them whole sweeps "
                    "the fund to miners")
            closed = []
            for c in coins:
                vault = self._vault(c["vault_id"])
                record = vault.get("stability_buffer_settlement")
                if record is None:
                    raise TokenLedgerError(
                        f"vault {c['vault_id']!r} has no presigned "
                        "fund coin: a recovery spent its lock "
                        "unsegregated and froze any accrued claim "
                        "unresolved, a legacy settlement inferred "
                        "cents, and neither is a coin a sweep may "
                        "release")
                if "stability_fund_sweep" in vault:
                    raise TokenLedgerError(
                        f"vault {c['vault_id']!r} fund coin already "
                        "swept (nullifier); a replayed or "
                        "re-presented consolidation books nothing")
                if c["sats"] != record["fund_fee_sats"] or \
                        not record["fund_fee_sats"] or \
                        vault["stability_fund_claim_cents"] != \
                        record["fund_fee_cents"]:
                    raise TokenLedgerError(
                        f"vault {c['vault_id']!r} coin is not its "
                        "presigned fund leg at the satoshis the CET "
                        "paid, with its claim open whole: one "
                        "satoshi invented, a tail that paid the "
                        "fund nothing, or books this record cannot "
                        "explain refuse whole")
                closed.append((vault, c))
            for vault, c in closed:
                vault["stability_fund_sweep"] = {
                    "outpoint": c["outpoint"], "sats": c["sats"],
                    "claim_cents_closed":
                        vault["stability_fund_claim_cents"],
                    "proof_id": proof_id}
                vault["stability_fund_claim_cents"] = 0
            self._rem["reserve_btc_sats"] += reserve_sats
            self._log("record_fund_coin_sweep", coins=coins,
                      reserve_sats=reserve_sats, fee_sats=fee_sats,
                      proof_id=proof_id)
            return {"coins_swept": len(coins),
                    "sats_swept": sum(c["sats"] for c in coins),
                    "fee_sats": fee_sats,
                    "reserve_btc_sats_added": reserve_sats,
                    "claim_cents_closed": sum(
                        v["stability_fund_sweep"]["claim_cents_closed"]
                        for v, _ in closed),
                    **self.fund_status()}
        return self._atomic(op)

    def request_forced_redeem(self, holder, amount_cents, block_height):
        """Secondary-holder forced redemption (AUD-06), block-clocked.

        Any SATD holder, not only a vault user. The SATD is locked in
        escrow at request time so it cannot be spent twice; the
        window is 1,008 Bitcoin blocks of attested height, never a
        sequencer timestamp. L1 inclusion proof is the real-world
        half this emulation does not verify.
        """
        def op():
            _check_account(holder, "holder"); _check_amount(amount_cents)
            if not isinstance(block_height, int) or \
                    isinstance(block_height, bool) or block_height < 0:
                raise TokenLedgerError("block_height must be a non-negative int")
            self._debit_satd(holder, amount_cents)
            self._credit_satd(FORCED_REDEEM_ESCROW_ACCOUNT, amount_cents)
            rid = self._rem["next_request_id"]; self._rem["next_request_id"] += 1
            req = {"request_id": rid, "holder": holder,
                   "amount_cents": amount_cents,
                   "requested_at_block": block_height,
                   "executable_at_block": block_height + FORCE_EXIT_WINDOW_BLOCKS}
            self._rem["forced_redeem_queue"].append(req)
            self._log("request_forced_redeem", holder=holder,
                      amount_cents=amount_cents, block_height=block_height)
            return dict(req)
        return self._atomic(op)

    def execute_forced_redeem(self, request_id, block_height):
        """Execute the OLDEST queued forced redemption, FIFO vaults.

        Backing is consumed from the oldest open vaults first, then
        escrow obligation; the socialised loss share applies, so a
        forced exit is neither a fee dodge nor a loss dodge.
        """
        def op():
            queue = self._rem["forced_redeem_queue"]
            if not queue or queue[0]["request_id"] != request_id:
                raise TokenLedgerError("forced redemption is strictly FIFO: "
                                       "only the oldest request executes")
            req = queue[0]
            if block_height < req["executable_at_block"]:
                raise TokenLedgerError(
                    f"window runs to block {req['executable_at_block']}, "
                    f"not {block_height}")
            amount = req["amount_cents"]
            if amount > self._total_obligations_cents():
                raise TokenLedgerError("amount exceeds total backing obligations")
            loss = self._take_global_loss(amount)
            fee = _redeem_fee_cents(amount)
            self._debit_satd(FORCED_REDEEM_ESCROW_ACCOUNT, amount)
            self._charge_fee(None, "redeem", fee, FUND_SHARE_MINT_REDEEM_BPS,
                             self.satd_supply() + fee)
            left, allocations = amount, []
            for vault in sorted(
                    (v for v in self._vaults.values()
                     if v["state"] in (VAULT_ACTIVE, VAULT_DEFAULTED)),
                    key=lambda v: (v["activation_seq"], v["vault_id"])):
                if not left:
                    break
                take = min(left, vault["mint_cents"] - vault["redeemed_cents"])
                if not take:
                    continue
                vault["redeemed_cents"] += take; left -= take
                allocations.append({"vault_id": vault["vault_id"],
                                    "cents": take})
                if vault["redeemed_cents"] == vault["mint_cents"]:
                    vault["state"] = VAULT_CLOSED
                    vault["close_reason"] = "forced_redeem_fifo"
                    self._release_buffer(vault)
                    self._burn_bull2_series(vault)
                    self._force_exits.pop(vault["vault_id"], None)
            if left:
                self._rem["escrow_obligation_cents"] -= left
                self._rem["escrow_assets_cents"] = max(
                    0, self._rem["escrow_assets_cents"] - left)
                allocations.append({"vault_id": None, "cents": left})
            queue.pop(0)
            self._log("execute_forced_redeem", request_id=request_id,
                      block_height=block_height)
            return {**req, "fee_cents": fee, "global_loss_cents": loss,
                    "net_claim_cents": max(0, amount - fee - loss),
                    "allocations": allocations}
        return self._atomic(op)

    # -- pause, oracle rotation, incident halt (issuance_state.py) --------
    #
    # One explicit machine; these are its attested input events, in
    # strict sequence order, exact replays idempotent.  There is
    # deliberately no unauthenticated pause, no resume after an
    # adjudicated theft, and no transition that touches a balance
    # or blocks an exit.  Inputs are attestations, labelled: this
    # engine verifies no oracle signature and no tribunal chain.

    def _issuance_event(self, kind, apply, fields):
        try:
            applied = apply()
        except IssuanceRefused as exc:
            raise TokenLedgerError(str(exc)) from exc
        if applied:
            self._log(kind, **fields)
        result = self.issuance_state()
        result["applied"] = applied
        result["idempotent_replay"] = not applied
        return result

    def record_breaker(self, active, attestation_id, event_seq=None):
        """Record a section 5.4 breaker state from an attestation.

        While active, activation (minting) rejects; redeem, transfer,
        roll, and close keep working.  Resume is only this declared
        transition, never a silent timeout on an attested clock
        (issuance_state.py).  ``event_seq`` may be omitted by the
        legacy callers that predate the machine; the machine then
        assigns the next number, and that path cannot detect its own
        replay -- sequenced callers get the full ordering rule.
        """
        def op():
            if not isinstance(active, bool):
                raise TokenLedgerError(
                    f"active must be a bool, not {active!r}")
            _check_id(attestation_id, "attestation_id")
            result = self._issuance_event(
                "record_breaker",
                lambda: self._issuance.record_breaker(
                    active, attestation_id, event_seq),
                {"active": active, "attestation_id": attestation_id,
                 "event_seq": event_seq})
            return {"breaker_active": self._issuance.breaker_active,
                    "attestation_id": attestation_id,
                    "issuance_state": result["state"],
                    "applied": result["applied"],
                    "idempotent_replay": result["idempotent_replay"]}
        return self._atomic(op)

    def declare_oracle_set(self, oracle_set_id, attestation_id, event_seq):
        """Declare the genesis oracle set, before any vault exists.

        Declared at genesis or not at all, like stake coverage: a
        ledger that already minted naming no set cannot retro-name
        one.  The Phase 1 bridge does not forward ``oracle_set_id``
        yet, so the undeclared regime is stated, not hidden."""
        def op():
            _check_id(oracle_set_id, "oracle_set_id")
            _check_id(attestation_id, "attestation_id")
            return self._issuance_event(
                "declare_oracle_set",
                lambda: self._issuance.declare_oracle_set(
                    oracle_set_id, attestation_id, event_seq,
                    has_vaults=bool(self._vaults)),
                {"oracle_set_id": oracle_set_id,
                 "attestation_id": attestation_id,
                 "event_seq": event_seq})
        return self._atomic(op)

    def record_oracle_set_failed(self, oracle_set_id, attestation_id,
                                 event_seq):
        """Section 5.4: a set that keeps conflicting is failed.

        Mint and roll refuse (the section 5.5 fallback is settlement
        only); exits stay open; a completed rotation is the only
        way out."""
        def op():
            _check_id(oracle_set_id, "oracle_set_id")
            _check_id(attestation_id, "attestation_id")
            return self._issuance_event(
                "record_oracle_set_failed",
                lambda: self._issuance.record_oracle_set_failed(
                    oracle_set_id, attestation_id, event_seq),
                {"oracle_set_id": oracle_set_id,
                 "attestation_id": attestation_id,
                 "event_seq": event_seq})
        return self._atomic(op)

    def announce_oracle_rotation(self, new_oracle_set_id, audit_note_id,
                                 announced_block, effective_block,
                                 attestation_id, event_seq):
        """Announce a timelocked rotation with its fresh audit note.

        The audit note is named, not read, by this emulation; the
        timelock length is a declared policy constant
        (issuance_state.py), not a spec number."""
        def op():
            _check_id(new_oracle_set_id, "new_oracle_set_id")
            _check_id(audit_note_id, "audit_note_id")
            _check_id(attestation_id, "attestation_id")
            return self._issuance_event(
                "announce_oracle_rotation",
                lambda: self._issuance.announce_rotation(
                    new_oracle_set_id, audit_note_id, announced_block,
                    effective_block, attestation_id, event_seq),
                {"new_oracle_set_id": new_oracle_set_id,
                 "audit_note_id": audit_note_id,
                 "announced_block": announced_block,
                 "effective_block": effective_block,
                 "attestation_id": attestation_id,
                 "event_seq": event_seq})
        return self._atomic(op)

    def cancel_oracle_rotation(self, new_oracle_set_id, block_height,
                               attestation_id, event_seq):
        """Cancel a pending rotation, only before it is effective."""
        def op():
            _check_id(new_oracle_set_id, "new_oracle_set_id")
            _check_id(attestation_id, "attestation_id")
            return self._issuance_event(
                "cancel_oracle_rotation",
                lambda: self._issuance.cancel_rotation(
                    new_oracle_set_id, block_height, attestation_id,
                    event_seq),
                {"new_oracle_set_id": new_oracle_set_id,
                 "block_height": block_height,
                 "attestation_id": attestation_id,
                 "event_seq": event_seq})
        return self._atomic(op)

    def activate_oracle_rotation(self, new_oracle_set_id, block_height,
                                 attestation_id, event_seq):
        """Switch the current set atomically, at or after the timelock.

        New vaults only: existing vaults keep the set recorded on
        them, and the retired set issues nothing from this line on."""
        def op():
            _check_id(new_oracle_set_id, "new_oracle_set_id")
            _check_id(attestation_id, "attestation_id")
            return self._issuance_event(
                "activate_oracle_rotation",
                lambda: self._issuance.activate_rotation(
                    new_oracle_set_id, block_height, attestation_id,
                    event_seq),
                {"new_oracle_set_id": new_oracle_set_id,
                 "block_height": block_height,
                 "attestation_id": attestation_id,
                 "event_seq": event_seq})
        return self._atomic(op)

    def record_adjudicated_theft(self, vault_id, verdict_id, theft_txid,
                                 event_seq):
        """An attested tribunal verdict halts issuance, terminally.

        The vault must exist here and is judged once; a second
        verdict on another vault still records.  Mint and roll are
        refused forever, exits stay open, and there is no resume
        method (SECURITY_PROFILE.md).  The verdict is an attestation
        -- this door verifies no proof; the verified door is
        ``seize_bonds_on_theft_proof`` -- and the asymmetry that
        makes that acceptable, plus its limit, are in
        issuance_state.py: the switch can only stop births."""
        def op():
            _check_id(verdict_id, "verdict_id")
            _check_id(theft_txid, "theft_txid")
            self._vault(vault_id)   # a verdict on nothing halts nothing
            return self._issuance_event(
                "record_adjudicated_theft",
                lambda: self._issuance.record_adjudicated_theft(
                    vault_id, verdict_id, theft_txid, event_seq),
                {"vault_id": vault_id, "verdict_id": verdict_id,
                 "theft_txid": theft_txid, "event_seq": event_seq})
        return self._atomic(op)

    # -- the autonomous supply cap (AUD-16) -----------------------------------

    def supply_cap_state(self):
        state = self._cap.to_dict()
        state["cap_cents"] = self._cap.cap_cents
        state["supply_cents"] = self.satd_supply()
        state["clean_blocks_required"] = CLEAN_BLOCKS_REQUIRED
        return state

    def record_supply_cap_adverse_event(self, block_height, kind,
                                        attestation_id):
        """Restart the clean clock at an attested height.

        Also the only way an internally booked loss (draw, haircut,
        socialised loss) stops blocking the next tier: the ledger
        knows it happened, an attestation says at what height, and
        heights never regress. "Depeg" remains an attested input --
        the machine is only as honest as that attestation.
        """
        def op():
            _check_id(attestation_id, "attestation_id")
            try:
                self._cap.record_adverse_event(block_height, kind)
            except ValueError as exc:
                raise TokenLedgerError(str(exc)) from exc
            self._log("record_supply_cap_adverse_event",
                      block_height=block_height, kind=kind,
                      attestation_id=attestation_id)
            return self.supply_cap_state()
        return self._atomic(op)

    def advance_supply_cap(self, block_height, attestation_id):
        """Advance one tier, or refuse saying which condition failed.

        Permissionless in shape -- the attestation names the height,
        the conditions are constants, and no signature anywhere can
        substitute for a clean clock that did not run.
        """
        def op():
            _check_id(attestation_id, "attestation_id")
            try:
                advanced = self._cap.try_advance(block_height)
            except ValueError as exc:
                raise TokenLedgerError(str(exc)) from exc
            if not advanced:
                if self._cap.adverse_pending:
                    why = ("a loss this ledger booked has no heighted "
                           "adverse record yet")
                elif self._cap.tier >= len(CAP_TIERS_CENTS) - 1:
                    why = "already at the last tier"
                else:
                    why = (f"clean clock at {block_height - self._cap.clean_since_block} "
                           f"of {CLEAN_BLOCKS_REQUIRED} blocks")
                raise TokenLedgerError(f"supply cap does not advance: {why}")
            self._log("advance_supply_cap", block_height=block_height,
                      attestation_id=attestation_id)
            return self.supply_cap_state()
        return self._atomic(op)

    # -- the stake-coverage gate (item 6) -------------------------------------

    def stake_coverage_state(self):
        state = self._coverage.to_dict()
        state["shards"] = {shard_id: self._coverage.shard_state(shard_id)
                           for shard_id in sorted(self._coverage.shards)}
        return state

    def require_stake_coverage(self, attestation_id):
        """Declare the regime at genesis, irreversibly.

        Refused once any vault exists: a ledger that already minted
        uncovered cannot switch the gate on and call the result
        covered.  There is no off switch and no admin key; what a
        caller who wants uncovered minting has is a different,
        honestly labelled ledger."""
        def op():
            _check_id(attestation_id, "attestation_id")
            if self._vaults:
                raise TokenLedgerError(
                    "stake coverage is declared at genesis or not at "
                    "all: this ledger already has vaults no bond was "
                    "ever charged for")
            try:
                self._coverage.require()
            except CoverageRefused as exc:
                raise TokenLedgerError(str(exc)) from exc
            self._log("require_stake_coverage",
                      attestation_id=attestation_id)
            return self.stake_coverage_state()
        return self._atomic(op)

    def require_verified_stake_coverage(
            self, contract_id, attestation_id,
            min_confirmations=MIN_CONFIRMATIONS_FLOOR):
        """Declare verified coverage at genesis, instead of attested.

        The verified-bond door (verified_bonds.py) as this ledger's
        only coverage gate: pinned registration, attested top-up and
        withdrawal are refused by the gate itself, shards exist only
        from judge-signed tribunal chains, and every birth re-derives
        its bonds from fresh evidence in the booking (birth
        certificate v4).  Genesis or not at all, no switching from
        the attested regime, no off switch, and the confirmation
        depth cannot be declared under the floor both real callers
        already require.  Labelled emulation: the tribunal chain is
        not a contract state proof and no L2 is chosen here."""
        def op():
            _check_id(contract_id, "contract_id")
            _check_id(attestation_id, "attestation_id")
            if self._vaults or self._coverage.required:
                raise TokenLedgerError(
                    "verified stake coverage is declared at genesis "
                    "or not at all: this ledger already has vaults or "
                    "a coverage regime, and neither is retroactively "
                    "verified by a declaration")
            if not isinstance(min_confirmations, int) or \
                    isinstance(min_confirmations, bool) or \
                    min_confirmations < MIN_CONFIRMATIONS_FLOOR:
                raise TokenLedgerError(
                    f"min_confirmations cannot be declared under "
                    f"{MIN_CONFIRMATIONS_FLOOR}; whoever builds the "
                    "gate does not get to weaken it in the same breath")
            try:
                gate = _verified_bonds_module().VerifiedStakeCoverage(
                    contract_id, min_confirmations)
                gate.require()
            except CoverageRefused as exc:
                raise TokenLedgerError(str(exc)) from exc
            self._coverage = gate
            self._log("require_verified_stake_coverage",
                      contract_id=contract_id,
                      attestation_id=attestation_id,
                      min_confirmations=min_confirmations)
            return self.stake_coverage_state()
        return self._atomic(op)

    def register_verified_coverage_shard(
            self, shard_id, threshold, judge_keys, tribunal_blocks,
            attested_now, btc_price_cents, bond_price_cents,
            prices_attested_at, attestation_id, bond_observed_at=None,
            bond_price_attested_at=None):
        """Register one shard from a verified tribunal chain, whole.

        No bond number is an argument: units and satoshis are
        re-derived from judge-signed, maturity-bound locks under the
        pinned contract, and the evidence travels in the event log
        so audit() replay re-validates it.  Judge keys are pinned
        inputs; roster succession is the author's decision, not
        this method's."""
        def op():
            _check_id(shard_id, "shard_id")
            _check_id(attestation_id, "attestation_id")
            if not self._verified_coverage():
                raise TokenLedgerError(
                    "verified shard registration needs the verified "
                    "coverage regime declared at genesis; the attested "
                    "regime is named, never quietly upgraded")
            if isinstance(judge_keys, dict):
                for judge in judge_keys:
                    _check_id(judge, "judge")
            try:
                state = self._coverage.register_verified_shard(
                    shard_id, threshold, judge_keys, tribunal_blocks,
                    attested_now, btc_price_cents, bond_price_cents,
                    prices_attested_at,
                    bond_observed_at=bond_observed_at,
                    bond_price_attested_at=bond_price_attested_at)
            except CoverageRefused as exc:
                raise TokenLedgerError(str(exc)) from exc
            self._log("register_verified_coverage_shard",
                      shard_id=shard_id, threshold=threshold,
                      judge_keys=copy.deepcopy(judge_keys),
                      tribunal_blocks=copy.deepcopy(tribunal_blocks),
                      attested_now=attested_now,
                      btc_price_cents=btc_price_cents,
                      bond_price_cents=bond_price_cents,
                      prices_attested_at=prices_attested_at,
                      attestation_id=attestation_id,
                      bond_observed_at=bond_observed_at,
                      bond_price_attested_at=bond_price_attested_at)
            return state
        return self._atomic(op)

    def register_coverage_shard(self, shard_id, bonds_sats, threshold,
                                attestation_id):
        """Register one disjoint bonded shard from an attestation.

        The bonds are attested numbers, not verified locks: this is
        the named attested regime, and under the verified regime the
        gate refuses this door by name (verified_bonds.py)."""
        def op():
            _check_id(shard_id, "shard_id")
            _check_id(attestation_id, "attestation_id")
            if isinstance(bonds_sats, dict):
                for judge in bonds_sats:
                    _check_id(judge, "judge")
            try:
                state = self._coverage.register_shard(
                    shard_id, bonds_sats, threshold)
            except CoverageRefused as exc:
                raise TokenLedgerError(str(exc)) from exc
            self._log("register_coverage_shard", shard_id=shard_id,
                      bonds_sats=copy.deepcopy(bonds_sats),
                      threshold=threshold, attestation_id=attestation_id)
            return state
        return self._atomic(op)

    def top_up_bond(self, shard_id, judge, sats, attestation_id):
        def op():
            _check_id(attestation_id, "attestation_id")
            try:
                state = self._coverage.top_up_bond(shard_id, judge, sats)
            except CoverageRefused as exc:
                raise TokenLedgerError(str(exc)) from exc
            self._log("top_up_bond", shard_id=shard_id, judge=judge,
                      sats=sats, attestation_id=attestation_id)
            return state
        return self._atomic(op)

    def withdraw_bond(self, shard_id, judge, sats, attestation_id):
        """No racing the gate: what stands never falls below the
        committed sum, margin included."""
        def op():
            _check_id(attestation_id, "attestation_id")
            try:
                state = self._coverage.withdraw_bond(shard_id, judge, sats)
            except CoverageRefused as exc:
                raise TokenLedgerError(str(exc)) from exc
            self._log("withdraw_bond", shard_id=shard_id, judge=judge,
                      sats=sats, attestation_id=attestation_id)
            return state
        return self._atomic(op)

    def release_coverage(self, vault_id, attested_now, attestation_id):
        """Free one vault's charges: liability passed *and* the vault
        no longer active or defaulted.  Stricter than the contract,
        which cannot see a settlement; this engine can see its own
        state, so time alone frees nothing here."""
        def op():
            _check_id(attestation_id, "attestation_id")
            vault = self._vault(vault_id)
            if vault["state"] in (VAULT_ACTIVE, VAULT_DEFAULTED):
                raise TokenLedgerError(
                    f"vault {vault_id!r} is {vault['state']}: its "
                    "coverage stands while it lives, whatever the "
                    "calendar says")
            try:
                record = self._coverage.release(vault_id, attested_now)
            except CoverageRefused as exc:
                raise TokenLedgerError(str(exc)) from exc
            self._log("release_coverage", vault_id=vault_id,
                      attested_now=attested_now,
                      attestation_id=attestation_id)
            return {"vault_id": vault_id, "released": record}
        return self._atomic(op)

    def _theft_gate(self):
        if not self._verified_coverage():
            raise TokenLedgerError(
                "theft registration and seizure need the verified "
                "coverage regime declared at genesis; attested bond "
                "numbers are not money a proof can seize")
        return self._coverage

    def theft_registration_terms(self, vault_id, authorized_txids,
                                 beneficiaries_bps, l1_blocks):
        """The terms every shard judge must sign for this vault.

        The outpoint is this ledger's own vault lock, never an
        argument: judges consent to liability for the UTXO that
        actually funded the birth, or the registration is decoration.
        Beneficiaries and shares ride inside the signed terms, the
        contract's shape, so the victims are pinned before any theft
        and never named after one.  Read-only; signing is the
        judges', booking is
        ``register_theft_tribunal_vault``."""
        vault = self._vault(vault_id)
        try:
            return self._theft_gate().theft_registration_terms(
                vault_id, vault["lock_proof_id"], authorized_txids,
                beneficiaries_bps, l1_blocks)
        except CoverageRefused as exc:
            raise TokenLedgerError(str(exc)) from exc

    def register_theft_tribunal_vault(self, terms, signatures,
                                      l1_blocks):
        """Book judge-signed theft liability for one live vault.

        Terms re-derived from the charge and the presented emulated
        L1 chain, every shard judge's consent checked against their
        pinned key, the outpoint required to be this vault's lock,
        and the evidence travels in the event log so ``audit()``
        replay re-verifies it.  Labelled emulation throughout
        (verified_bonds.py): no script, no SPV relay, no contract."""
        def op():
            gate = self._theft_gate()
            if not isinstance(terms, dict):
                raise TokenLedgerError("registration terms must be a dict")
            vault = self._vault(terms.get("vault_id"))
            if vault["state"] not in (VAULT_ACTIVE, VAULT_DEFAULTED):
                raise TokenLedgerError(
                    f"vault {terms['vault_id']!r} is {vault['state']}: "
                    "theft liability registers for a live vault, not "
                    "around one already finished")
            if terms.get("outpoint") != vault["lock_proof_id"]:
                raise TokenLedgerError(
                    "registration outpoint is not this vault's lock; "
                    "liability for somebody else's UTXO covers nothing")
            try:
                booked = gate.register_theft_vault(
                    terms, signatures, l1_blocks)
            except CoverageRefused as exc:
                raise TokenLedgerError(str(exc)) from exc
            self._log("register_theft_tribunal_vault",
                      terms=copy.deepcopy(terms),
                      signatures=copy.deepcopy(signatures),
                      l1_blocks=copy.deepcopy(l1_blocks))
            return booked
        return self._atomic(op)

    def seize_bonds_on_theft_proof(self, vault_id, theft_txid,
                                   signatures, l1_blocks,
                                   tribunal_blocks, presenter,
                                   attested_now, btc_price_cents,
                                   bond_price_cents, prices_attested_at,
                                   event_seq):
        """A verified theft proof seizes the signers and halts issuance.

        One atomic step: the proof re-derived whole (signed
        registration, confirmed unauthorized spend descending from
        the signed tip, threshold pinned-key signatures over the
        exact transaction, bonds re-derived from fresh tribunal
        evidence), the sentence booked in bond units with every unit
        accounted, and the terminal adjudicated-theft halt recorded
        in the issuance machine -- a seizure that left minting open,
        or a halt whose seizure rolled back, cannot be observed.
        The same proof again is a no-op that consumes no event
        sequence; a second vault's theft pays from the reserve.
        Holders' balances and exits are untouched: compensation is
        a bond-unit pool, not SATD minted from a verdict, claimed by
        the beneficiaries pinned at registration and by nobody else
        (verified_bonds.py, exact limits)."""
        def op():
            gate = self._theft_gate()
            _check_account(presenter, "presenter")
            self._vault(vault_id)
            try:
                record = gate.seize_on_theft_proof(
                    vault_id, theft_txid, signatures, l1_blocks,
                    tribunal_blocks, presenter, attested_now,
                    btc_price_cents, bond_price_cents, prices_attested_at)
            except CoverageRefused as exc:
                raise TokenLedgerError(str(exc)) from exc
            if record["idempotent_replay"]:
                return record
            judged = [i for i in self._issuance.theft_incidents
                      if i["vault_id"] == vault_id]
            if judged and judged[0]["theft_txid"] != theft_txid:
                raise TokenLedgerError(
                    f"vault {vault_id!r} was already judged for "
                    f"{judged[0]['theft_txid']!r}; one incident per "
                    "vault, whichever door judged it first")
            if not judged:
                try:
                    self._issuance.record_adjudicated_theft(
                        vault_id, f"theft-proof-{theft_txid}",
                        theft_txid, event_seq)
                except IssuanceRefused as exc:
                    raise TokenLedgerError(str(exc)) from exc
            self._log("seize_bonds_on_theft_proof", vault_id=vault_id,
                      theft_txid=theft_txid,
                      signatures=copy.deepcopy(signatures),
                      l1_blocks=copy.deepcopy(l1_blocks),
                      tribunal_blocks=copy.deepcopy(tribunal_blocks),
                      presenter=presenter, attested_now=attested_now,
                      btc_price_cents=btc_price_cents,
                      bond_price_cents=bond_price_cents,
                      prices_attested_at=prices_attested_at,
                      event_seq=event_seq)
            return record
        return self._atomic(op)

    def _pool_claim(self, kind, vault_id, claimant, signature):
        def op():
            gate = self._theft_gate()
            _check_account(claimant, "claimant")
            self._vault(vault_id)
            try:
                record = getattr(gate, f"claim_{kind}")(
                    vault_id, claimant, signature)
            except CoverageRefused as exc:
                raise TokenLedgerError(str(exc)) from exc
            if record["idempotent_replay"]:
                return record       # nothing moved, nothing logged
            self._log(f"claim_tribunal_{kind}", vault_id=vault_id,
                      claimant=claimant, signature=signature)
            return record
        return self._atomic(op)

    def claim_tribunal_compensation(self, vault_id, claimant, signature):
        """One pinned beneficiary collects their share of a sentence.

        The claim signs the sentence and carries no amount: the gate
        re-derives the entitlement from the shares every judge signed
        at registration and the compensation the sentence fixed, so
        an inflated or partial amount is not expressible, order
        changes nothing, a shortfall stays a shortfall and the same
        authenticated claim again pays nothing twice.  Deliberately
        open under the terminal theft halt -- the seizure halts
        issuance, so a halt that blocked claims would strand exactly
        the victims the sentence exists for, and stopping births was
        never stopping exits.  The units land in the claimant's
        tribunal-unit balance in this engine's accounting; no SATD
        is minted, no holder balance moves, and custody of tribunal
        units remains the contract's (verified_bonds.py)."""
        return self._pool_claim("compensation", vault_id, claimant,
                                signature)

    def claim_tribunal_bounty(self, vault_id, claimant, signature):
        """The presenter of one sentence pulls its bounty, once.

        Same shape as compensation: a signature over the sentence,
        no amount, the entitlement re-derived from the record, open
        under the halt, accounting only.  The mutual reserve has no
        such door, here or in the contract: only a later sentence
        draws it."""
        return self._pool_claim("bounty", vault_id, claimant, signature)

    # -- the birth-proof regime (the opaque door) -----------------------------

    def birth_proof_state(self):
        return self._birth.to_dict()

    def declare_birth_proof_regime(
            self, verifier_pubkeys, attestation_id,
            min_confirmations=MIN_CONFIRMATIONS_FLOOR,
            genesis_nonce=None):
        """Pin the verifier keys at genesis, irreversibly.

        Refused once any vault exists: a ledger that already birthed
        on strings cannot switch the gate on and call the result
        verified.  There is no off switch and no key rotation by
        redeclaration; what a caller who wants opaque births has is
        a different, honestly labelled ledger (birth_proof.py)."""
        def op():
            _check_id(attestation_id, "attestation_id")
            if self._vaults:
                raise TokenLedgerError(
                    "the birth-proof regime is declared at genesis or "
                    "not at all: this ledger already has vaults born "
                    "on opaque strings")
            try:
                self._birth.declare(
                    verifier_pubkeys, min_confirmations,
                    genesis_block=self._cap.genesis_block,
                    genesis_nonce=genesis_nonce)
            except BirthProofRefused as exc:
                raise TokenLedgerError(str(exc)) from exc
            self._log("declare_birth_proof_regime",
                      verifier_pubkeys=list(self._birth.verifiers),
                      attestation_id=attestation_id,
                      min_confirmations=min_confirmations,
                      genesis_nonce=self._birth.genesis_nonce)
            return self.birth_proof_state()
        return self._atomic(op)

    # -- serialization and audit ----------------------------------------------

    def to_dict(self):
        return {
            "satd_balances": dict(sorted(self._satd.items())),
            "bull2_balances": {
                series: dict(sorted(holders.items()))
                for series, holders in sorted(self._bull2.items())
            },
            "vaults": copy.deepcopy(self._vaults),
            "breaker_active": self._issuance.breaker_active,
            "issuance": self._issuance.to_dict(),
            "force_exits": copy.deepcopy(self._force_exits),
            "clock": self._clock,
            "remediation": copy.deepcopy(self._rem),
            "supply_cap": self._cap.to_dict(),
            "stake_coverage": self._coverage.to_dict(),
            "birth_proof": self._birth.to_dict(),
            "events": copy.deepcopy(self._events),
        }

    @classmethod
    def from_dict(cls, data):
        """Restore from ``to_dict`` output, rejecting any tampering.

        The structure is validated strictly, then the event log is
        replayed and must reproduce the serialized state exactly; a
        hand-edited balance, vault field, forced-exit request, clock,
        or event fails here. States serialized before forced exit
        existed (without ``force_exits``/``clock``) are rejected:
        there is no production state to migrate.
        """
        if not isinstance(data, dict) or set(data) != {
                "satd_balances", "bull2_balances", "vaults",
                "breaker_active", "issuance", "force_exits", "clock",
                "remediation", "supply_cap", "stake_coverage",
                "birth_proof", "events"}:
            raise TokenLedgerError("serialized ledger has wrong shape")
        if not isinstance(data["breaker_active"], bool):
            raise TokenLedgerError("breaker_active must be a bool")
        for field in ("satd_balances", "bull2_balances", "vaults",
                      "force_exits"):
            if not isinstance(data[field], dict):
                raise TokenLedgerError(f"{field} must be a dict")
        for vault_id, pending in data["force_exits"].items():
            if not isinstance(pending, dict):
                raise TokenLedgerError(
                    f"force_exits[{vault_id!r}] must be a dict")
        _check_timestamp(data["clock"], "clock")
        if not isinstance(data["events"], list):
            raise TokenLedgerError("events must be a list")
        total_entries = (
            len(data["events"]) + len(data["vaults"])
            + len(data["satd_balances"]) + len(data["force_exits"])
            + sum(1 + (len(holders) if isinstance(holders, dict) else 1)
                  for holders in data["bull2_balances"].values())
            # The sub-stores are deep-copied and (for coverage and
            # issuance) re-validated below, and the audit replay
            # re-derives them: their nested entries are restore cost
            # exactly like the top-level ones, so they are judged
            # against the same limit, before any deep copy.  Each
            # walk stops just past the limit, so counting a hostile
            # sub-store is itself bounded.
            + count_serialized_entries(data["issuance"],
                                       MAX_SERIALIZED_ENTRIES)
            + count_serialized_entries(data["stake_coverage"],
                                       MAX_SERIALIZED_ENTRIES)
            + count_serialized_entries(data["remediation"],
                                       MAX_SERIALIZED_ENTRIES))
        if total_entries > MAX_SERIALIZED_ENTRIES:
            raise TokenLedgerError(
                f"serialized ledger has {total_entries} entries, above "
                f"the {MAX_SERIALIZED_ENTRIES} entry limit; its length "
                "is judged before any entry is read")
        ledger = cls()
        ledger._satd = _wrap(copy.deepcopy(data["satd_balances"]),
                             ledger._journal)
        ledger._bull2 = _wrap(copy.deepcopy(data["bull2_balances"]),
                              ledger._journal)
        ledger._vaults = _wrap(copy.deepcopy(data["vaults"]),
                               ledger._journal)
        # Rebuild the derived lock index from the restored records:
        # first record in insertion order wins, exactly the vault
        # the former full scan in _check_birth would have named.
        lock_index = {}
        for record in ledger._vaults.values():
            if isinstance(record, dict) \
                    and "lock_proof_id" in record \
                    and "vault_id" in record:
                lock_index.setdefault(record["lock_proof_id"],
                                      record["vault_id"])
        ledger._lock_index = _wrap(lock_index, ledger._journal)
        try:
            ledger._issuance = IssuanceState.from_dict(
                copy.deepcopy(data["issuance"]))
        except IssuanceRefused as exc:
            raise TokenLedgerError(str(exc)) from exc
        if data["breaker_active"] != ledger._issuance.breaker_active:
            raise TokenLedgerError(
                "breaker_active disagrees with the issuance state; "
                "the machine is the record, the boolean is a view")
        ledger._force_exits = _wrap(copy.deepcopy(data["force_exits"]),
                                    ledger._journal)
        ledger._clock = data["clock"]
        if not isinstance(data["remediation"], dict):
            raise TokenLedgerError("remediation must be a dict")
        ledger._rem = _wrap(copy.deepcopy(data["remediation"]),
                            ledger._journal)
        try:
            ledger._cap = SupplyCap.from_dict(data["supply_cap"])
        except ValueError as exc:
            raise TokenLedgerError(str(exc)) from exc
        try:
            coverage = data["stake_coverage"]
            ledger._coverage = (
                _verified_bonds_module().VerifiedStakeCoverage.from_dict(
                    copy.deepcopy(coverage))
                if isinstance(coverage, dict) and "verified" in coverage
                else StakeCoverage.from_dict(copy.deepcopy(coverage)))
        except CoverageRefused as exc:
            raise TokenLedgerError(str(exc)) from exc
        try:
            ledger._birth = BirthProofRegime.from_dict(data["birth_proof"])
        except BirthProofRefused as exc:
            raise TokenLedgerError(str(exc)) from exc
        ledger._events = copy.deepcopy(data["events"])
        ledger.audit()
        return ledger

    def audit(self):
        """Replay the event log and compare against live state.

        Returns True when every balance, supply, vault record, the
        breaker state, pending forced-exit requests, and the clock
        re-derive exactly; raises AuditError listing the mismatches
        otherwise.
        """
        replay = TokenLedger(genesis_block=self._cap.genesis_block)
        # The replay ledger is discarded whole on any failure, so its
        # operations need no per-operation rollback snapshot; taking
        # one per event made the replay quadratic in the log length.
        replay._replay_fast = True
        try:
            for event in self._events:
                if not isinstance(event, dict) or "type" not in event:
                    raise AuditError(f"malformed event {event!r}")
                kind = event["type"]
                args = {k: v for k, v in event.items()
                        if k not in ("seq", "type")}
                method = getattr(replay, kind, None)
                if method is None or kind.startswith("_") \
                        or kind in ("audit", "to_dict", "from_dict"):
                    raise AuditError(f"unknown event type {kind!r}")
                method(**args)
        except AuditError:
            raise
        except Exception as exc:
            raise AuditError(f"event log does not replay: {exc}") from exc
        live, derived = self.to_dict(), replay.to_dict()
        if live == derived:
            return True
        mismatches = [field for field in live if live[field] != derived[field]]
        raise AuditError(
            "live state does not re-derive from the event log; "
            f"mismatched fields: {mismatches}")

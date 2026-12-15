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
  the vault lifecycle. Transferring BULL2 never transfers the DLC
  counterparty role: ``hp_of_record`` keeps the top-up and roll
  obligations no matter who holds the series.
- The roll fee reading is OPEN (spec section 11.7). A roll therefore
  charges no fee in this engine and records ``fee_charged_cents = 0``
  with an explicit note, rather than assuming a reading.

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
- Stability fees and transfers move SATD between accounts and
  conserve supply. Insurance draws burn SATD from the fund account,
  extinguishing that claim against the pool; the BTC payout itself is
  an L1 event outside this engine.

Invariant: at all times, total SATD supply (including system
accounts) equals the sum of ``M`` over every vault ever activated,
minus cumulative net redeem burns (gross minus fee), minus cumulative
close burns, minus cumulative insurance draws. ``audit()`` checks the
stronger statement that replaying the event log reproduces every
balance, supply, and vault record exactly.

Fee splitting and rounding (mirrors prototype/cli/ledger.py):
fees are ``amount * bps // 10_000`` (floor); the insurance fund share
is ``fee * share_bps // 10_000`` (floor) and the remainder goes to the
fee sink, so the parts always sum exactly to the fee. Haircuts round
up (ceil) so a recorded haircut never understates the loss. The fund
target is 10.5% of supply, rounded up; while the fund is at or above
target (checked before the fee credit, against the supply after the
operation's own issuance/burn), the share that would go to the fund
goes to the fee sink instead (spec section 7: funding "until the
target is reached"). A share that crosses the target from below is
credited in full; the redirect applies from the next fee onward.

There are no admin functions: no mint without a caller-attested
funded-lock event, no balance editing, no pause switch. The section
5.4 circuit breaker enters as an attested input event
(``record_breaker``); while it is active, activation (minting) is
rejected and redemption, transfers, rolls, and closes still work.

Limits: accounts are bare string ids with no signatures or
authentication -- the caller is a trusted sequencer. A
``lock_proof_id`` is an opaque attestation id, not a verified L1
proof. Nothing here deploys to Citrea or anywhere else, creates a
real token, or touches real funds.
"""

from __future__ import annotations

import copy

MINT_FEE_BPS = 10
REDEEM_FEE_BPS = 10
STABILITY_FEE_BPS_ANNUAL = 300
FUND_SHARE_MINT_REDEEM_BPS = 5_000   # 50% of mint/redeem fees, spec section 7
FUND_SHARE_STABILITY_BPS = 2_000     # 20% of the stability fee
FUND_TARGET_BPS = 1_050              # 10.5% of SATD supply, spec section 7

INSURANCE_FUND_ACCOUNT = "system:insurance-fund"
FEE_SINK_ACCOUNT = "system:fee-sink"
RESERVED_ACCOUNTS = frozenset({INSURANCE_FUND_ACCOUNT, FEE_SINK_ACCOUNT})

MAX_ID_LENGTH = 128
MAX_AMOUNT_CENTS = 10 ** 18

VAULT_ACTIVE = "ACTIVE"
VAULT_DEFAULTED = "DEFAULTED"
VAULT_CLOSED = "CLOSED"      # fully redeemed or presenter-burned
VAULT_ROLLED = "ROLLED"      # superseded by a successor vault

CLOSE_REASONS = frozenset({"maturity", "roll_trigger", "manual"})

ROLL_FEE_NOTE = (
    "roll fee reading is open (spec section 11.7); "
    "no roll fee charged by this engine"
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


def _ceil_div(num, den):
    return -(-num // den)


class TokenLedger:
    """Emulated Phase 2 rollup accounting: SATD + BULL2 + vaults."""

    def __init__(self):
        self._satd = {INSURANCE_FUND_ACCOUNT: 0, FEE_SINK_ACCOUNT: 0}
        self._bull2 = {}          # series (vault_id) -> {holder: units}
        self._vaults = {}         # vault_id -> record dict
        self._breaker_active = False
        self._events = []         # append-only log of accepted operations

    # -- internal helpers -------------------------------------------------

    def _atomic(self, fn):
        """Run fn(); on any rejection restore the exact prior state."""
        backup = (copy.deepcopy(self._satd), copy.deepcopy(self._bull2),
                  copy.deepcopy(self._vaults), self._breaker_active,
                  copy.deepcopy(self._events))
        try:
            return fn()
        except Exception:
            (self._satd, self._bull2, self._vaults,
             self._breaker_active, self._events) = backup
            raise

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
        to_fund, to_sink = self._split_fee(
            fee_cents, fund_share_bps, supply_for_target)
        self._credit_satd(INSURANCE_FUND_ACCOUNT, to_fund)
        self._credit_satd(FEE_SINK_ACCOUNT, to_sink)
        vault["fees"].append({
            "kind": kind,
            "fee_cents": fee_cents,
            "to_insurance_fund_cents": to_fund,
            "to_fee_sink_cents": to_sink,
        })
        return to_fund, to_sink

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
                          rolled_from=None):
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
            "bull2_issued_units": mint_cents,
            "bull2_settlement_claims": None,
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

    @property
    def breaker_active(self):
        return self._breaker_active

    def vault_record(self, vault_id):
        return copy.deepcopy(self._vault(vault_id))

    def vault_ids(self):
        return sorted(self._vaults)

    def events(self):
        return copy.deepcopy(self._events)

    # -- vault activation (the only mint path) ------------------------------

    def activate_vault(self, vault_id, user, hp_of_record, mint_cents,
                       lock_proof_id, mint_fee_bps=MINT_FEE_BPS):
        """Mint SATD + BULL2 against a caller-attested funded L1 lock.

        ``lock_proof_id`` is an opaque attestation id in this
        emulation, not a verified L1 proof; without one there is no
        mint. Vault ids are single-use forever, including after close.
        """
        def op():
            _check_id(vault_id, "vault_id")
            _check_account(user, "user")
            _check_account(hp_of_record, "hp_of_record")
            _check_amount(mint_cents, "mint_cents")
            _check_id(lock_proof_id, "lock_proof_id")
            _check_bps(mint_fee_bps, "mint_fee_bps", high=9_999)
            if self._breaker_active:
                raise TokenLedgerError(
                    "circuit breaker is active; minting is paused "
                    "(spec section 5.4)")
            if vault_id in self._vaults:
                raise TokenLedgerError(
                    f"vault {vault_id!r} already exists; vault ids are "
                    "single-use and a vault can never mint twice")
            fee_cents = mint_cents * mint_fee_bps // 10_000
            if fee_cents >= mint_cents:
                raise TokenLedgerError("mint fee would consume the mint")
            vault = self._new_vault_record(
                vault_id, user, hp_of_record, mint_cents, mint_fee_bps,
                fee_cents, lock_proof_id)
            self._vaults[vault_id] = vault
            self._credit_satd(user, mint_cents - fee_cents)
            to_fund, to_sink = self._charge_fee(
                vault, "mint", fee_cents, FUND_SHARE_MINT_REDEEM_BPS,
                supply_for_target=self.satd_supply() + fee_cents)
            self._bull2[vault_id] = {hp_of_record: mint_cents}
            self._log("activate_vault", vault_id=vault_id, user=user,
                      hp_of_record=hp_of_record, mint_cents=mint_cents,
                      lock_proof_id=lock_proof_id,
                      mint_fee_bps=mint_fee_bps)
            record = copy.deepcopy(vault)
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

        The redeem fee (10 bps of the gross amount, floored) is taken
        from the burned amount and split 50% fund / remainder sink;
        the net claim is ``amount - fee``, reduced by the vault's
        haircut (ceil) if it defaulted. Partial redeems are allowed;
        when cumulative gross redeemed reaches ``M`` the vault closes
        and its BULL2 series is burned with per-holder claims recorded.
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
            fee_cents = amount_cents * REDEEM_FEE_BPS // 10_000
            self._debit_satd(holder, amount_cents)
            to_fund, to_sink = self._charge_fee(
                vault, "redeem", fee_cents, FUND_SHARE_MINT_REDEEM_BPS,
                supply_for_target=self.satd_supply() + fee_cents)
            gross_claim = amount_cents - fee_cents
            haircut_cents = _ceil_div(
                gross_claim * vault["haircut_bps"], 10_000)
            vault["redeemed_cents"] += amount_cents
            vault["redeem_fees_cents"] += fee_cents
            claims = None
            if vault["redeemed_cents"] == vault["mint_cents"]:
                vault["state"] = VAULT_CLOSED
                vault["close_reason"] = "redeemed"
                claims = self._burn_bull2_series(vault)
            self._log("redeem", vault_id=vault_id, holder=holder,
                      amount_cents=amount_cents)
            return {
                "vault_id": vault_id, "holder": holder,
                "amount_cents": amount_cents, "fee_cents": fee_cents,
                "fee_to_insurance_fund_cents": to_fund,
                "fee_to_fee_sink_cents": to_sink,
                "haircut_cents": haircut_cents,
                "net_claim_cents": gross_claim - haircut_cents,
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
        vault is ``roll_vault``, which burns no SATD.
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
            vault["redeemed_cents"] = vault["mint_cents"]
            vault["state"] = VAULT_CLOSED
            vault["close_reason"] = reason
            claims = self._burn_bull2_series(vault)
            self._log("close_vault", vault_id=vault_id,
                      presenter=presenter, reason=reason)
            return {
                "vault_id": vault_id, "presenter": presenter,
                "reason": reason, "burned_cents": remaining,
                "fee_cents": 0, "haircut_cents": haircut_cents,
                "net_claim_cents": remaining - haircut_cents,
                "vault_state": vault["state"],
                "bull2_settlement_claims": claims,
            }
        return self._atomic(op)

    def roll_vault(self, old_vault_id, new_vault_id, lock_proof_id,
                   new_hp_of_record=None):
        """Roll an ACTIVE vault into a successor with the same ``M``.

        SATD is untouched (supply unchanged, balances unchanged) and
        no roll fee is charged -- the roll fee reading is open (spec
        section 11.7), recorded explicitly on the result. The old
        BULL2 series is burned with holder claims recorded; the new
        series is issued 1:1 to the successor's hedge provider of
        record (the old one unless ``new_hp_of_record`` is given).
        The successor needs its own attested funded-lock id.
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
            claims = self._burn_bull2_series(old)
            old["state"] = VAULT_ROLLED
            old["close_reason"] = "rolled"
            old["rolled_to"] = new_vault_id
            new = self._new_vault_record(
                new_vault_id, old["user"], hp, old["mint_cents"],
                mint_fee_bps=0, mint_fee_cents=0,
                lock_proof_id=lock_proof_id, rolled_from=old_vault_id)
            self._vaults[new_vault_id] = new
            self._bull2[new_vault_id] = {hp: old["mint_cents"]}
            self._log("roll_vault", old_vault_id=old_vault_id,
                      new_vault_id=new_vault_id,
                      lock_proof_id=lock_proof_id,
                      new_hp_of_record=new_hp_of_record)
            return {
                "old_vault_id": old_vault_id,
                "new_vault_id": new_vault_id,
                "mint_cents": old["mint_cents"],
                "hp_of_record": hp,
                "fee_charged_cents": 0,
                "fee_note": ROLL_FEE_NOTE,
                "bull2_settlement_claims": claims,
                "new_vault": copy.deepcopy(new),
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
            vault["haircut_bps"] = haircut_bps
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
        the split is 20% insurance fund / 80% fee sink. Distribution
        from the sink to the hedge provider is outside this engine.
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
            cumulative = (vault["mint_cents"] * STABILITY_FEE_BPS_ANNUAL
                          * total_days // (10_000 * 365))
            fee_cents = cumulative - vault["stability_fees_cents"]
            payer = vault["user"]
            if self._satd.get(payer, 0) < fee_cents:
                raise TokenLedgerError(
                    f"insufficient SATD balance for stability-fee "
                    f"payer {payer!r}: {self._satd.get(payer, 0)} < "
                    f"{fee_cents}")
            self._debit_satd(payer, fee_cents)
            to_fund, to_sink = self._charge_fee(
                vault, "stability", fee_cents, FUND_SHARE_STABILITY_BPS,
                supply_for_target=self.satd_supply() + fee_cents)
            vault["stability_days_accrued"] = total_days
            vault["stability_fees_cents"] += fee_cents
            self._log("accrue_stability_fee", vault_id=vault_id, days=days)
            return {"vault_id": vault_id, "days": days,
                    "fee_cents": fee_cents, "payer": payer,
                    "fee_to_insurance_fund_cents": to_fund,
                    "fee_to_fee_sink_cents": to_sink,
                    "stability_days_accrued": total_days}
        return self._atomic(op)

    # -- circuit breaker (attested input, not an admin switch) ----------------

    def record_breaker(self, active, attestation_id):
        """Record a section 5.4 breaker state from an attestation.

        While active, activation (minting) rejects; redeem, transfer,
        roll, and close keep working. There is deliberately no
        unauthenticated pause: every change names its attestation id.
        """
        def op():
            if not isinstance(active, bool):
                raise TokenLedgerError(
                    f"active must be a bool, not {active!r}")
            _check_id(attestation_id, "attestation_id")
            self._breaker_active = active
            self._log("record_breaker", active=active,
                      attestation_id=attestation_id)
            return {"breaker_active": active,
                    "attestation_id": attestation_id}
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
            "breaker_active": self._breaker_active,
            "events": copy.deepcopy(self._events),
        }

    @classmethod
    def from_dict(cls, data):
        """Restore from ``to_dict`` output, rejecting any tampering.

        The structure is validated strictly, then the event log is
        replayed and must reproduce the serialized state exactly; a
        hand-edited balance, vault field, or event fails here.
        """
        if not isinstance(data, dict) or set(data) != {
                "satd_balances", "bull2_balances", "vaults",
                "breaker_active", "events"}:
            raise TokenLedgerError("serialized ledger has wrong shape")
        if not isinstance(data["breaker_active"], bool):
            raise TokenLedgerError("breaker_active must be a bool")
        for field in ("satd_balances", "bull2_balances", "vaults"):
            if not isinstance(data[field], dict):
                raise TokenLedgerError(f"{field} must be a dict")
        if not isinstance(data["events"], list):
            raise TokenLedgerError("events must be a list")
        ledger = cls()
        ledger._satd = copy.deepcopy(data["satd_balances"])
        ledger._bull2 = copy.deepcopy(data["bull2_balances"])
        ledger._vaults = copy.deepcopy(data["vaults"])
        ledger._breaker_active = data["breaker_active"]
        ledger._events = copy.deepcopy(data["events"])
        ledger.audit()
        return ledger

    def audit(self):
        """Replay the event log and compare against live state.

        Returns True when every balance, supply, vault record, and
        the breaker state re-derive exactly; raises AuditError
        listing the mismatches otherwise.
        """
        replay = TokenLedger()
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

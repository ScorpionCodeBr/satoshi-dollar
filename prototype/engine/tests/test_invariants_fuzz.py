"""Invariant / property-based fuzz tests for the token ledger.

Drives long seeded random sequences of valid and invalid operations
across many vaults and accounts and asserts the engine invariants
after *every* attempted operation, accepted or rejected:

1. ``audit()`` passes: replaying the append-only event log
   re-derives the live state exactly.
2. SATD supply conservation, under the exact identity the engine
   documents (token_ledger.py, "Conservation model"): supply equals
   the sum of ``M`` over every vault ever *activated* (a roll
   successor mints nothing, so it is excluded), minus cumulative net
   redeem burns (gross minus fee, forced-exit burns included),
   minus cumulative close burns, minus cumulative insurance draws.
   The fund and the fee sink are ordinary SATD balances in reserved
   system accounts, so they are inside supply, not added to it:
   user balances + fund + sink == supply. A driver-side ghost
   ledger, updated only from operation results, must agree with
   both the live supply and the vault-record derivation.
3. No negative balances anywhere, and no zero-balance entries for
   user accounts or BULL2 holders (the engine prunes those; only
   the two reserved system accounts may sit at zero).
4. BULL2 per-series conservation: a live (ACTIVE/DEFAULTED) series
   holds exactly ``M`` units in total; a burned (CLOSED/ROLLED)
   series holds zero and its recorded settlement claims sum to
   ``M``.
5. Rejected operations are atomic: ``to_dict()`` is identical
   before and after.
6. ``to_dict``/``from_dict`` round-trips periodically and at the
   end of each sequence (canonical JSON equality, so bool/int
   confusion cannot hide).

Plus the fee-sink attribution identity (sink balance == sum over
vaults of HP-claimable + undistributed protocol amounts), per-vault
fee-ledger consistency, the cumulative stability-fee formula, and
forced-exit pending-request/clock consistency.

Standard library only, fixed seeds, deterministic. Run from the
repo root:
    python3 -m unittest prototype.engine.tests.test_invariants_fuzz -v
or:
    python3 -m unittest discover -s prototype/engine/tests \
        -p test_invariants_fuzz.py -v
"""

import copy
import json
import os
import random
import sys
import unittest
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from token_ledger import (  # noqa: E402
    FEE_SINK_ACCOUNT,
    FORCE_EXIT_WINDOW_SECONDS,
    INSURANCE_FUND_ACCOUNT,
    MAX_AMOUNT_CENTS,
    MAX_TIMESTAMP,
    RESERVED_ACCOUNTS,
    STABILITY_FEE_BPS_ANNUAL,
    TokenLedger,
    TokenLedgerError,
)

ACCOUNTS = ["alice", "bob", "carol", "dave",
            "erin", "frank", "grace", "heidi"]
T0 = 1_700_000_000  # base attested timestamp for forced exits
W = FORCE_EXIT_WINDOW_SECONDS

SEEDS = [20261215, 1, 7, 42, 1337, 90210]
OPS_PER_SEED = 150
# Cap vault records per sequence so audit()'s full replay after
# every operation stays cheap (replay cost is quadratic in sequence
# length); sequences stay long, state stays bounded. Past the cap,
# activation/roll attempts become transfers.
MAX_VAULTS = 14
ROUND_TRIP_EVERY = 20  # attempted operations

KNOWN_EVENT_TYPES = {
    "activate_vault", "transfer_satd", "transfer_bull2", "redeem",
    "close_vault", "roll_vault", "request_force_exit",
    "cancel_force_exit", "execute_force_exit", "apply_haircut",
    "draw_insurance", "accrue_stability_fee", "claim_fee_sink",
    "record_breaker",
}

# Operation weights for the random driver. Every engine mutator is
# represented; transfers/redeems/accruals dominate because they move
# money, lifecycle operations are rarer so vaults live a while.
OP_WEIGHTS = [
    ("activate_vault", 13),
    ("transfer_satd", 16),
    ("transfer_bull2", 12),
    ("redeem", 14),
    ("close_vault", 6),
    ("roll_vault", 8),
    ("accrue_stability_fee", 10),
    ("claim_fee_sink", 6),
    ("record_breaker", 3),
    ("apply_haircut", 4),
    ("draw_insurance", 3),
    ("request_force_exit", 4),
    ("cancel_force_exit", 2),
    ("execute_force_exit", 4),
]

BAD_IDS = ["", "   ", " alice", "alice ", "x" * 129, None, 42, True,
           "bad\x01id"]
BAD_AMOUNTS = [0, -1, -100_000, True, False, 1.5, 100.0, "100",
               None, MAX_AMOUNT_CENTS + 1]


def canonical(state):
    """Type-sensitive canonical form (True != 1, unlike dict ==)."""
    return json.dumps(state, sort_keys=True)


class Ghost:
    """Driver-side accounting, updated only from accepted results.

    This is the independent side of the conservation identity: it
    never reads ledger state, so agreement is meaningful.
    """

    def __init__(self):
        self.supply = 0
        self.accepted = 0
        self.clock = 0
        self.breaker_active = False

    def apply(self, op, params, result):
        self.accepted += 1
        if op == "activate_vault":
            self.supply += params["mint_cents"]
        elif op == "redeem":
            self.supply -= params["amount_cents"] - result["fee_cents"]
        elif op == "close_vault":
            self.supply -= result["burned_cents"]
        elif op == "execute_force_exit":
            self.supply -= result["burned_cents"] - result["fee_cents"]
            self.clock = params["executed_at"]
        elif op == "apply_haircut":
            self.supply -= result["fund_draw_cents"]
        elif op == "draw_insurance":
            self.supply -= params["amount_cents"]
        elif op == "record_breaker":
            self.breaker_active = params["active"]
        elif op == "request_force_exit":
            self.clock = params["requested_at"]
        elif op == "cancel_force_exit":
            self.clock = params["cancelled_at"]
        # transfer_satd, transfer_bull2, roll_vault,
        # accrue_stability_fee and claim_fee_sink move existing
        # SATD/BULL2 or touch no SATD at all: supply is unchanged.


def assert_invariants(test, ledger, state, ghost, context):
    """Assert every invariant against one to_dict() snapshot."""
    def check(condition, message):
        test.assertTrue(condition, f"{context}: {message}")

    # (1) Event-log replay re-derives the live state.
    test.assertTrue(ledger.audit(), f"{context}: audit() failed")

    satd = state["satd_balances"]
    bull2 = state["bull2_balances"]
    vaults = state["vaults"]
    events = state["events"]

    # (3) No negative balances; reserved accounts always present;
    # user/BULL2 entries are pruned at zero, never stored as zero.
    for account in RESERVED_ACCOUNTS:
        check(account in satd, f"reserved account {account} missing")
    for account, balance in satd.items():
        check(isinstance(balance, int) and not isinstance(balance, bool),
              f"SATD balance of {account!r} is not an int: {balance!r}")
        check(balance >= 0,
              f"negative SATD balance for {account!r}: {balance}")
        if account not in RESERVED_ACCOUNTS:
            check(balance > 0,
                  f"zero SATD entry stored for user {account!r}")
    for series, holders in bull2.items():
        for holder, units in holders.items():
            check(holder not in RESERVED_ACCOUNTS,
                  f"reserved account holds BULL2 in {series!r}")
            check(isinstance(units, int) and units > 0,
                  f"non-positive BULL2 entry {series!r}/{holder!r}: "
                  f"{units!r}")

    # (2) SATD supply conservation, three ways that must agree:
    # sum of balances (fund and sink are inside supply), the ghost
    # ledger built from operation results, and the vault-record
    # derivation. For the derivation, a vault's net burn so far is
    # redeemed_cents - redeem_fees_cents in every exit path: a
    # redeem adds gross to redeemed and its fee to redeem_fees, a
    # close adds the burned remainder to redeemed with no fee, and
    # a forced exit adds the remainder and its redeem fee. Roll
    # successors mint nothing (rolled_from is set), so only true
    # activations contribute their M.
    supply = sum(satd.values())
    user_total = sum(balance for account, balance in satd.items()
                     if account not in RESERVED_ACCOUNTS)
    check(user_total + sum(satd[a] for a in RESERVED_ACCOUNTS) == supply,
          "user + fund + sink != supply")
    check(supply == ledger.satd_supply(),
          f"balance sum {supply} != satd_supply() "
          f"{ledger.satd_supply()}")
    check(supply == ghost.supply,
          f"supply {supply} != ghost supply {ghost.supply}")
    check(supply >= 0, f"negative supply {supply}")
    activated = sum(v["mint_cents"] for v in vaults.values()
                    if v["rolled_from"] is None)
    net_burned = sum(v["redeemed_cents"] - v["redeem_fees_cents"]
                     for v in vaults.values())
    insurance_drawn = sum(v["insurance_drawn_cents"]
                          for v in vaults.values())
    check(supply == activated - net_burned - insurance_drawn,
          f"supply {supply} != activated {activated} - net burned "
          f"{net_burned} - insurance drawn {insurance_drawn}")

    # Fee-sink attribution: every cent in the sink is either
    # HP-claimable stability pay or undistributed protocol balance.
    attributed = sum(v["fee_sink_protocol_cents"] for v in vaults.values())
    check(ledger.fee_sink_balance() == attributed,
          f"keeper+oracle pools {ledger.fee_sink_balance()} != "
          f"attributed {attributed}")
    for v in vaults.values():
        check(v["stability_buffer_initial_cents"] ==
              v["stability_buffer_remaining_cents"]
              + v["stability_buffer_refunded_cents"]
              + v["stability_buffer_to_holder_cents"]
              + v["stability_fees_cents"]
              + (0 if v["state"] != "CLOSED" else 0)
              or v["close_reason"] == "l1_settlement_escrow",
              "stability buffer not conserved")

    # (4) BULL2 per-series conservation, plus vault-record sanity.
    check(set(bull2) == set(vaults),
          "BULL2 series set != vault id set")
    for vault_id, vault in vaults.items():
        where = f"{context}, vault {vault_id!r}"
        mint = vault["mint_cents"]
        check(vault["bull2_issued_units"] == mint,
              f"{where}: BULL2 issued != M")
        check(vault["user"] not in RESERVED_ACCOUNTS
              and vault["hp_of_record"] not in RESERVED_ACCOUNTS,
              f"{where}: reserved account as user/HP")
        check(0 <= vault["redeemed_cents"] <= mint,
              f"{where}: redeemed {vault['redeemed_cents']} outside "
              f"[0, {mint}]")
        check(0 <= vault["haircut_bps"] <= 10_000,
              f"{where}: haircut_bps out of range")
        check(vault["insurance_drawn_cents"] >= 0,
              f"{where}: negative insurance drawn")
        series_supply = sum(bull2[vault_id].values())
        claims = vault["bull2_settlement_claims"]
        if vault["state"] in ("ACTIVE", "DEFAULTED"):
            check(series_supply == mint,
                  f"{where}: live BULL2 supply {series_supply} "
                  f"!= M {mint}")
            check(claims is None,
                  f"{where}: live vault has settlement claims")
            check(vault["close_reason"] is None
                  and vault["rolled_to"] is None,
                  f"{where}: live vault has close/roll markers")
        else:
            check(vault["state"] in ("CLOSED", "ROLLED"),
                  f"{where}: unknown state {vault['state']!r}")
            check(series_supply == 0,
                  f"{where}: burned BULL2 supply {series_supply} != 0")
            check(claims is not None
                  and sum(claims.values()) == mint
                  and all(units > 0 for units in claims.values()),
                  f"{where}: settlement claims do not sum to M")
        if vault["state"] == "CLOSED":
            check(vault["redeemed_cents"] == mint,
                  f"{where}: closed but redeemed != M")
            check(vault["close_reason"] in (
                "redeemed", "maturity", "roll_trigger", "manual",
                "force_exit"),
                f"{where}: bad close_reason "
                f"{vault['close_reason']!r}")
        if vault["state"] == "ROLLED":
            check(vault["close_reason"] == "rolled",
                  f"{where}: rolled vault close_reason != 'rolled'")
            successor = vaults.get(vault["rolled_to"])
            check(successor is not None
                  and successor["rolled_from"] == vault_id
                  and successor["mint_cents"] == mint
                  and successor["user"] == vault["user"],
                  f"{where}: successor link broken")
        if vault["rolled_from"] is not None:
            predecessor = vaults.get(vault["rolled_from"])
            check(predecessor is not None
                  and predecessor["rolled_to"] == vault_id,
                  f"{where}: predecessor link broken")
            check(vault["mint_fee_cents"] == 0,
                  f"{where}: roll successor charged a mint fee")
        if vault["haircut_bps"] > 0:
            check(vault["state"] in ("DEFAULTED", "CLOSED"),
                  f"{where}: haircut on a {vault['state']} vault")
        if vault["insurance_drawn_cents"] > 0:
            check(vault["state"] in ("DEFAULTED", "CLOSED"),
                  f"{where}: insurance drawn on a "
                  f"{vault['state']} vault")

        # Per-vault fee ledger: entries split exactly, totals match
        # the record fields, and sink attribution matches the
        # stability (HP-claimable) vs mint/redeem (protocol) rule.
        by_kind = Counter()
        sink_by_kind = Counter()
        for entry in vault["fees"]:
            check(entry["kind"] in ("mint", "redeem", "stability"),
                  f"{where}: unknown fee kind {entry['kind']!r}")
            check(entry["fee_cents"]
                  == entry["to_insurance_fund_cents"]
                  + entry["to_fee_sink_cents"],
                  f"{where}: fee split does not sum to the fee")
            check(entry["fee_cents"] >= 0
                  and entry["to_insurance_fund_cents"] >= 0
                  and entry["to_fee_sink_cents"] >= 0,
                  f"{where}: negative fee entry")
            by_kind[entry["kind"]] += entry["fee_cents"]
            sink_by_kind[entry["kind"]] += entry["to_fee_sink_cents"]
        mint_entries = [e for e in vault["fees"]
                        if e["kind"] == "mint"]
        if vault["rolled_from"] is None:
            check(len(mint_entries) == 1
                  and mint_entries[0]["fee_cents"]
                  == vault["mint_fee_cents"],
                  f"{where}: mint fee entry mismatch")
        else:
            check(not mint_entries,
                  f"{where}: roll successor has a mint fee entry")
        check(by_kind["redeem"] == vault["redeem_fees_cents"],
              f"{where}: redeem fee entries != redeem_fees_cents")
        check(by_kind["stability"] == vault["stability_fees_cents"],
              f"{where}: stability fee entries != "
              f"stability_fees_cents")
        check(sink_by_kind["mint"] + sink_by_kind["redeem"]
              == vault["fee_sink_protocol_cents"],
              f"{where}: protocol sink attribution mismatch")
        check(sink_by_kind["stability"]
              == vault["fee_sink_hp_claimable_cents"]
              + vault["fee_sink_distributed_to_hp_cents"],
              f"{where}: HP sink attribution mismatch")

        # Stability fee is the cumulative formula, floored once.
        expected_stability = (
            mint * STABILITY_FEE_BPS_ANNUAL
            * vault["stability_days_accrued"] // (10_000 * 365))
        check(vault["stability_fees_cents"] == expected_stability,
              f"{where}: stability fees "
              f"{vault['stability_fees_cents']} != cumulative "
              f"formula {expected_stability}")

    # Forced-exit pending requests and the monotonic clock.
    check(state["clock"] == ghost.clock,
          f"clock {state['clock']} != ghost clock {ghost.clock}")
    check(state["breaker_active"] == ghost.breaker_active,
          "breaker state != ghost breaker state")
    for vault_id, pending in state["force_exits"].items():
        vault = vaults.get(vault_id)
        check(vault is not None,
              f"pending forced exit for unknown vault {vault_id!r}")
        check(pending["vault_id"] == vault_id
              and pending["requester"] == vault["user"]
              and pending["deadline"]
              == pending["requested_at"] + W
              and pending["requested_at"] <= state["clock"],
              f"malformed pending forced exit {pending!r}")
        check(vault["state"] in ("ACTIVE", "DEFAULTED"),
              f"pending forced exit on {vault['state']} vault "
              f"{vault_id!r}")

    # Event log shape: contiguous seq, known types, one event per
    # accepted operation (rejections append nothing).
    check(len(events) == ghost.accepted,
          f"event count {len(events)} != accepted operations "
          f"{ghost.accepted}")
    for index, event in enumerate(events):
        check(event["seq"] == index
              and event["type"] in KNOWN_EVENT_TYPES,
              f"malformed event at {index}: {event!r}")


def assert_round_trip(test, ledger, state, context):
    """(6) to_dict/from_dict round-trip equality, type-sensitive."""
    restored = TokenLedger.from_dict(copy.deepcopy(state))
    test.assertEqual(canonical(restored.to_dict()), canonical(state),
                     f"{context}: round-trip state differs")
    test.assertTrue(restored.audit(),
                    f"{context}: restored ledger fails audit()")
    # The live ledger must be untouched by the round-trip.
    test.assertEqual(canonical(ledger.to_dict()), canonical(state),
                     f"{context}: round-trip mutated the live ledger")


class Driver:
    """State-aware random operation generator for one sequence.

    Most operations are aimed at succeeding (funded sender, live
    vault, amount within balance/remaining, correct claimant or
    requester); a deliberate minority are corrupted in exactly one
    way (bad type, reserved account, self-transfer, over-amount,
    wrong actor, clock regression, ...) so rejections and their
    atomicity are exercised throughout, not just at the start.
    """

    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.seed = seed
        self.vault_counter = 0
        self.now = T0  # driver attested time; only moves forward

    # -- picking helpers -------------------------------------------------

    def fresh_vault_id(self):
        self.vault_counter += 1
        return f"v{self.seed}-{self.vault_counter}"

    def account(self, corrupt=0.06):
        rng = self.rng
        roll = rng.random()
        if roll < corrupt / 2:
            return rng.choice(sorted(RESERVED_ACCOUNTS))
        if roll < corrupt:
            return rng.choice(BAD_IDS)
        return rng.choice(ACCOUNTS)

    def amount(self, cap=None, corrupt=0.10):
        """Random amount; biased within cap when a cap is known."""
        rng = self.rng
        roll = rng.random()
        if roll < corrupt / 2:
            return rng.choice(BAD_AMOUNTS)
        if cap is not None and cap > 0:
            if roll < 0.70:
                return rng.randint(1, cap)
            if roll < 0.80:
                return cap  # exact-balance / exact-remaining edge
            if roll < 0.90:
                return cap + rng.randint(1, 1_000)  # just over
            return rng.choice([1, 2, 99, 100, 999, 1_000, 10_000])
        return rng.choice([1, 7, 99, 100, 999, 1_000, 1_500, 10_000,
                           50_000, 100_000, 999_999, 1_000_000,
                           2_000_000])

    def pick_vault(self, state, states=None, aim=0.75):
        """Existing vault id, biased to the given states; sometimes
        an unknown or malformed id."""
        rng = self.rng
        vaults = state["vaults"]
        if rng.random() < 0.05:
            return rng.choice(["vault-404", "nope", ""] + BAD_IDS[:4])
        if not vaults:
            return "vault-404"
        if states and rng.random() < aim:
            matching = [vid for vid, v in vaults.items()
                        if v["state"] in states]
            if matching:
                return rng.choice(matching)
        return rng.choice(sorted(vaults))

    def funded_account(self, state, aim=0.80):
        rng = self.rng
        funded = [a for a, b in state["satd_balances"].items()
                  if a not in RESERVED_ACCOUNTS and b > 0]
        if funded and rng.random() < aim:
            return rng.choice(funded)
        return self.account()

    # -- operation generators: each returns (op_name, kwargs) -----------

    def gen_activate(self, state):
        rng = self.rng
        if len(state["vaults"]) >= MAX_VAULTS:
            return self.gen_transfer_satd(state)
        # While the breaker is active these attempts reject; that
        # is wanted coverage, not a generator bug.
        vault_id = self.fresh_vault_id()
        if state["vaults"] and rng.random() < 0.08:
            vault_id = rng.choice(sorted(state["vaults"]))  # reuse
        mint = rng.choice([1, 2, 99, 100, 999, 1_000, 1_500, 9_999,
                           10_000, 50_000, 100_000, 250_000,
                           1_000_000, 1_000_000])
        fee_bps = rng.choice([0, 1, 10, 10, 10, 10, 25, 100, 500,
                              9_999, 10_000, -1, True])
        lock = f"lock-{vault_id}-{rng.randint(0, 10 ** 6)}"
        if rng.random() < 0.04:
            lock = rng.choice(["", "   ", None, 123])
        return "activate_vault", {
            "vault_id": vault_id,
            "user": self.account(),
            "hp_of_record": self.account(),
            "mint_cents": mint if rng.random() > 0.03
            else rng.choice(BAD_AMOUNTS),
            "lock_proof_id": lock,
            "mint_fee_bps": fee_bps,
        }

    def gen_transfer_satd(self, state):
        rng = self.rng
        sender = self.funded_account(state)
        balance = state["satd_balances"].get(sender, 0) \
            if isinstance(sender, str) else 0
        recipient = self.account()
        if rng.random() < 0.05:
            recipient = sender  # self-transfer must reject
        return "transfer_satd", {
            "from_account": sender,
            "to_account": recipient,
            "amount_cents": self.amount(cap=balance or None),
        }

    def gen_transfer_bull2(self, state):
        rng = self.rng
        live = [vid for vid, holders in state["bull2_balances"].items()
                if holders]
        if live and rng.random() < 0.85:
            series = rng.choice(live)
            sender = rng.choice(sorted(state["bull2_balances"][series]))
            balance = state["bull2_balances"][series][sender]
        else:
            series = self.pick_vault(state)
            sender = self.account()
            balance = state["bull2_balances"].get(series, {}).get(
                sender, 0) if isinstance(series, str) else 0
        recipient = self.account()
        if rng.random() < 0.05:
            recipient = sender
        return "transfer_bull2", {
            "series": series,
            "from_account": sender,
            "to_account": recipient,
            "amount_units": self.amount(cap=balance or None),
        }

    def gen_redeem(self, state):
        rng = self.rng
        vault_id = self.pick_vault(state, ("ACTIVE", "DEFAULTED"))
        vault = state["vaults"].get(vault_id)
        holder = self.funded_account(state)
        cap = None
        if vault is not None and isinstance(holder, str):
            remaining = vault["mint_cents"] - vault["redeemed_cents"]
            cap = min(remaining,
                      state["satd_balances"].get(holder, 0)) or None
        return "redeem", {
            "vault_id": vault_id,
            "holder": holder,
            "amount_cents": self.amount(cap=cap),
        }

    def gen_close(self, state):
        rng = self.rng
        vault_id = self.pick_vault(state, ("ACTIVE", "DEFAULTED"))
        # The presenter must burn the whole remainder, so aim at the
        # richest account; sometimes aim elsewhere and reject.
        balances = {a: b for a, b in state["satd_balances"].items()
                    if a not in RESERVED_ACCOUNTS}
        if balances and rng.random() < 0.75:
            presenter = max(balances, key=balances.get)
        else:
            presenter = self.account()
        reason = rng.choice(["maturity", "manual", "roll_trigger",
                             "maturity", "manual", "because", "",
                             None])
        return "close_vault", {
            "vault_id": vault_id,
            "presenter": presenter,
            "reason": reason,
        }

    def gen_roll(self, state):
        rng = self.rng
        if len(state["vaults"]) >= MAX_VAULTS:
            return self.gen_transfer_bull2(state)
        old_id = self.pick_vault(state, ("ACTIVE",))
        new_id = self.fresh_vault_id()
        if state["vaults"] and rng.random() < 0.08:
            new_id = rng.choice(sorted(state["vaults"]))  # reuse
        new_hp = None
        roll = rng.random()
        if roll < 0.35:
            new_hp = rng.choice(ACCOUNTS)
        elif roll < 0.40:
            new_hp = rng.choice(sorted(RESERVED_ACCOUNTS) + BAD_IDS)
        lock = f"lock-{new_id}-{rng.randint(0, 10 ** 6)}"
        if rng.random() < 0.04:
            lock = rng.choice(["", None])
        return "roll_vault", {
            "old_vault_id": old_id,
            "new_vault_id": new_id,
            "lock_proof_id": lock,
            "new_hp_of_record": new_hp,
        }

    def gen_accrue(self, state):
        rng = self.rng
        days = rng.choice([1, 1, 7, 15, 30, 30, 90, 180, 365,
                           0, -1, 36_500, 36_501, True, 1.5, "30"])
        return "accrue_stability_fee", {
            "vault_id": self.pick_vault(state, ("ACTIVE",)),
            "days": days,
        }

    def gen_claim(self, state):
        rng = self.rng
        claimable = [vid for vid, v in state["vaults"].items()
                     if v["fee_sink_hp_claimable_cents"] > 0]
        if claimable and rng.random() < 0.75:
            vault_id = rng.choice(claimable)
            claimant = state["vaults"][vault_id]["hp_of_record"]
            if rng.random() < 0.25:
                claimant = self.account()  # wrong claimant rejects
        else:
            vault_id = self.pick_vault(state)
            vault = state["vaults"].get(vault_id)
            if vault is not None and rng.random() < 0.6:
                claimant = vault["hp_of_record"]
            else:
                claimant = self.account()
        return "claim_fee_sink", {
            "vault_id": vault_id,
            "claimant": claimant,
        }

    def gen_breaker(self, state):
        rng = self.rng
        # Bias toward clearing an active breaker so minting does
        # not stay paused for most of a sequence; activation
        # rejections under the breaker still get exercised.
        active = rng.random() < (0.15 if state["breaker_active"]
                                 else 0.35)
        if rng.random() < 0.06:
            active = rng.choice([1, 0, "yes", None])
        attestation = f"att-{rng.randint(0, 10 ** 6)}"
        if rng.random() < 0.05:
            attestation = rng.choice(["", None, 7])
        return "record_breaker", {
            "active": active,
            "attestation_id": attestation,
        }

    def gen_haircut(self, state):
        rng = self.rng
        fund = state["satd_balances"][INSURANCE_FUND_ACCOUNT]
        draw = rng.choice([0, 0, 0, 1, fund // 2, fund, fund + 1,
                           rng.randint(0, fund + 10) if fund else 1])
        if rng.random() < 0.04:
            draw = rng.choice(BAD_AMOUNTS[2:])  # types, not zero
        return "apply_haircut", {
            "vault_id": self.pick_vault(state, ("ACTIVE",)),
            "haircut_bps": rng.choice([0, 1, 100, 333, 500, 1_000,
                                       5_000, 9_999, 10_000, 10_001,
                                       -1, True]),
            "fund_draw_cents": draw,
        }

    def gen_draw(self, state):
        fund = state["satd_balances"][INSURANCE_FUND_ACCOUNT]
        return "draw_insurance", {
            "vault_id": self.pick_vault(state, ("DEFAULTED",)),
            "amount_cents": self.amount(cap=fund or None),
        }

    def _timestamp(self, state, base=None):
        """Attested timestamp: mostly forward, sometimes regressed
        or malformed. Successful operations move the ledger clock;
        the driver clock tracks the highest time it has offered."""
        rng = self.rng
        roll = rng.random()
        if roll < 0.04:
            return rng.choice([True, 1.5, -1, "1700000000", None,
                               MAX_TIMESTAMP + 1])
        if roll < 0.09 and state["clock"] > 0:
            return state["clock"] - rng.randint(1, 1_000)  # regress
        start = self.now if base is None else max(self.now, base)
        stamp = start + rng.choice([0, 0, 1, 60, 3_600, 86_400])
        if rng.random() < 0.10:
            stamp += W  # jump past pending deadlines
        self.now = max(self.now, stamp)
        return stamp

    def gen_force_request(self, state):
        rng = self.rng
        vault_id = self.pick_vault(state, ("ACTIVE", "DEFAULTED"))
        vault = state["vaults"].get(vault_id)
        if vault is not None and rng.random() < 0.80:
            requester = vault["user"]
        else:
            requester = self.account()
        return "request_force_exit", {
            "vault_id": vault_id,
            "requester": requester,
            "requested_at": self._timestamp(state),
        }

    def gen_force_cancel(self, state):
        rng = self.rng
        pending = state["force_exits"]
        if pending and rng.random() < 0.90:
            vault_id = rng.choice(sorted(pending))
            requester = pending[vault_id]["requester"]
            if rng.random() < 0.10:
                requester = self.account()
        else:
            vault_id = self.pick_vault(state)
            requester = self.account()
        return "cancel_force_exit", {
            "vault_id": vault_id,
            "requester": requester,
            "cancelled_at": self._timestamp(state),
        }

    def gen_force_execute(self, state):
        rng = self.rng
        pending = state["force_exits"]
        if pending and rng.random() < 0.85:
            vault_id = rng.choice(sorted(pending))
            requester = pending[vault_id]["requester"]
            if rng.random() < 0.15:
                requester = self.account()
            deadline = pending[vault_id]["deadline"]
            if rng.random() < 0.75:
                # At or after the deadline (and never below the
                # ledger clock): execution can succeed if the
                # requester holds the remaining gross notional.
                stamp = self._timestamp(
                    state, base=max(deadline, state["clock"]))
                if isinstance(stamp, int) \
                        and not isinstance(stamp, bool) \
                        and stamp < deadline:
                    # A regressed draw would only test the clock;
                    # this branch aims at a successful execution.
                    # (Malformed stamps pass through and reject.)
                    stamp = max(deadline, state["clock"])
                    self.now = max(self.now, stamp)
            else:
                stamp = self._timestamp(state)  # likely too early
        else:
            vault_id = self.pick_vault(state)
            requester = self.account()
            stamp = self._timestamp(state)
        return "execute_force_exit", {
            "vault_id": vault_id,
            "requester": requester,
            "executed_at": stamp,
        }

    GENERATORS = {
        "activate_vault": gen_activate,
        "transfer_satd": gen_transfer_satd,
        "transfer_bull2": gen_transfer_bull2,
        "redeem": gen_redeem,
        "close_vault": gen_close,
        "roll_vault": gen_roll,
        "accrue_stability_fee": gen_accrue,
        "claim_fee_sink": gen_claim,
        "record_breaker": gen_breaker,
        "apply_haircut": gen_haircut,
        "draw_insurance": gen_draw,
        "request_force_exit": gen_force_request,
        "cancel_force_exit": gen_force_cancel,
        "execute_force_exit": gen_force_execute,
    }

    def next_op(self, state):
        names = [name for name, _ in OP_WEIGHTS]
        weights = [weight for _, weight in OP_WEIGHTS]
        op = self.rng.choices(names, weights=weights, k=1)[0]
        return self.GENERATORS[op](self, state)


def run_sequence(test, seed, ops):
    """Drive one seeded sequence, asserting invariants throughout.

    Returns (ledger, stats) where stats counts attempted, accepted
    and rejected operations per type.
    """
    rng = random.Random(seed ^ 0x5EED)  # bootstrap choices only
    ledger = TokenLedger()
    ghost = Ghost()
    driver = Driver(seed)
    stats = {"attempted": Counter(), "accepted": Counter(),
             "rejected": Counter()}

    state = ledger.to_dict()
    assert_invariants(test, ledger, state, ghost,
                      f"seed {seed}, initial state")

    # Bootstrap: a few funded vaults up front (one tiny, for fee
    # rounding) so early transfers/redeems have something to move.
    # These go through the same invariant checks as random ops.
    bootstrap = [
        ("activate_vault", {
            "vault_id": driver.fresh_vault_id(), "user": "alice",
            "hp_of_record": "erin",
            "mint_cents": 1_000_000, "lock_proof_id": "lock-boot-1",
            "mint_fee_bps": 10}),
        ("activate_vault", {
            "vault_id": driver.fresh_vault_id(), "user": "bob",
            "hp_of_record": "frank", "mint_cents": 1_500,
            "lock_proof_id": "lock-boot-2", "mint_fee_bps": 10}),
        ("activate_vault", {
            "vault_id": driver.fresh_vault_id(), "user": "carol",
            "hp_of_record": "grace", "mint_cents": 250_000,
            "lock_proof_id": "lock-boot-3",
            "mint_fee_bps": rng.choice([0, 10])}),
    ]

    plan = list(bootstrap)
    for step in range(ops):
        if plan:
            op, params = plan.pop(0)
        else:
            op, params = driver.next_op(state)
        context = (f"seed {seed}, step {step}, {op}({params!r})")
        stats["attempted"][op] += 1
        before = state
        try:
            result = getattr(ledger, op)(**params)
        except TokenLedgerError:
            stats["rejected"][op] += 1
            state = ledger.to_dict()
            # (5) Rejection is atomic: state identical afterwards.
            test.assertEqual(
                state, before,
                f"{context}: rejected operation mutated state")
            test.assertEqual(
                canonical(state), canonical(before),
                f"{context}: rejected operation mutated state "
                f"(canonical form)")
        else:
            stats["accepted"][op] += 1
            ghost.apply(op, params, result)
            state = ledger.to_dict()
        assert_invariants(test, ledger, state, ghost, context)
        if (step + 1) % ROUND_TRIP_EVERY == 0:
            assert_round_trip(test, ledger, state, context)

    assert_round_trip(test, ledger, state, f"seed {seed}, final")
    return ledger, stats


class InvariantFuzzTest(unittest.TestCase):
    def test_empty_ledger_invariants(self):
        ledger = TokenLedger()
        assert_invariants(self, ledger, ledger.to_dict(), Ghost(),
                          "empty ledger")
        assert_round_trip(self, ledger, ledger.to_dict(),
                          "empty ledger")

    def test_seeded_random_sequences(self):
        totals = {"attempted": Counter(), "accepted": Counter(),
                  "rejected": Counter()}
        for seed in SEEDS:
            with self.subTest(seed=seed):
                ledger, stats = run_sequence(self, seed, OPS_PER_SEED)
                attempted = sum(stats["attempted"].values())
                accepted = sum(stats["accepted"].values())
                rejected = sum(stats["rejected"].values())
                for kind in totals:
                    totals[kind].update(stats[kind])
                print(f"seed {seed}: {attempted} attempted, "
                      f"{accepted} accepted, {rejected} rejected, "
                      f"{len(ledger.vault_ids())} vaults, "
                      f"supply {ledger.satd_supply()}")
                # The mix must stay meaningful: neither all-accept
                # (no atomicity coverage) nor all-reject (no state
                # evolution), and several vaults must have lived.
                self.assertEqual(attempted, OPS_PER_SEED)
                self.assertGreaterEqual(accepted, OPS_PER_SEED // 3)
                self.assertGreaterEqual(rejected, OPS_PER_SEED // 10)
                self.assertGreaterEqual(len(ledger.vault_ids()), 4)
        # Across all seeds every mutator was attempted, and the
        # money-moving core was accepted at least once somewhere.
        # (The scripted lifecycle test below guarantees acceptance
        # of every single mutator deterministically.)
        for op, _ in OP_WEIGHTS:
            self.assertGreater(totals["attempted"][op], 0, op)
        for op in ("activate_vault", "transfer_satd",
                   "transfer_bull2", "redeem", "roll_vault",
                   "accrue_stability_fee", "record_breaker"):
            self.assertGreater(totals["accepted"][op], 0, op)
        print("fuzz totals: "
              f"{sum(totals['attempted'].values())} attempted, "
              f"{sum(totals['accepted'].values())} accepted, "
              f"{sum(totals['rejected'].values())} rejected; "
              f"accepted by op: {dict(sorted(totals['accepted'].items()))}")

    def test_same_seed_is_deterministic(self):
        first, first_stats = run_sequence(self, SEEDS[0], 60)
        second, second_stats = run_sequence(self, SEEDS[0], 60)
        self.assertEqual(canonical(first.to_dict()),
                         canonical(second.to_dict()))
        self.assertEqual(first_stats["accepted"],
                         second_stats["accepted"])
        self.assertEqual(first_stats["rejected"],
                         second_stats["rejected"])


class ScriptedLifecycleInvariantTest(unittest.TestCase):
    """One deterministic pass through every mutator, invariants
    asserted after each step, so acceptance coverage of the rarer
    paths (claim, haircut, draw, close, forced exit) never depends
    on the random draw."""

    def test_every_mutator_under_invariants(self):
        ledger = TokenLedger()
        ghost = Ghost()
        state = ledger.to_dict()
        steps = [
            # Fee-free vault so alice holds the full gross M and can
            # burn remainders without a top-up.
            ("activate_vault", {
                "vault_id": "life-1", "user": "alice",
                "hp_of_record": "erin", "mint_cents": 1_000_000,
                "lock_proof_id": "lock-life-1", "mint_fee_bps": 0}),
            ("activate_vault", {
                "vault_id": "life-2", "user": "bob",
                "hp_of_record": "frank", "mint_cents": 500_000,
                "lock_proof_id": "lock-life-2", "mint_fee_bps": 10}),
            ("transfer_satd", {"from_account": "alice",
                               "to_account": "bob",
                               "amount_cents": 10_000}),
            ("transfer_bull2", {"series": "life-1",
                                "from_account": "erin",
                                "to_account": "bob",
                                "amount_units": 250_000}),
            ("accrue_stability_fee", {"vault_id": "life-1",
                                      "days": 7}),
            ("claim_fee_sink", {"vault_id": "life-1",
                                "claimant": "erin"}),
            ("record_breaker", {"active": True,
                                "attestation_id": "att-life-1"}),
            # Minting pauses under the breaker; redeem still works.
            ("activate_vault", {
                "vault_id": "life-3", "user": "carol",
                "hp_of_record": "grace", "mint_cents": 100_000,
                "lock_proof_id": "lock-life-3", "mint_fee_bps": 10}),
            ("redeem", {"vault_id": "life-2", "holder": "bob",
                        "amount_cents": 50_000}),
            ("record_breaker", {"active": False,
                                "attestation_id": "att-life-2"}),
            ("request_force_exit", {"vault_id": "life-1",
                                    "requester": "alice",
                                    "requested_at": T0}),
            # Roll carries the pending request to the successor.
            ("roll_vault", {"old_vault_id": "life-1",
                            "new_vault_id": "life-1b",
                            "lock_proof_id": "lock-life-1b",
                            "new_hp_of_record": "heidi"}),
            ("cancel_force_exit", {"vault_id": "life-1b",
                                   "requester": "alice",
                                   "cancelled_at": T0 + 10}),
            ("request_force_exit", {"vault_id": "life-1b",
                                    "requester": "alice",
                                    "requested_at": T0 + 20}),
            # Too early: must reject atomically.
            ("execute_force_exit", {"vault_id": "life-1b",
                                    "requester": "alice",
                                    "executed_at": T0 + 20 + W - 1}),
            ("apply_haircut", {"vault_id": "life-2",
                               "haircut_bps": 333,
                               "fund_draw_cents": 100}),
            ("draw_insurance", {"vault_id": "life-2",
                                "amount_cents": 50}),
            ("close_vault", {"vault_id": "life-2",
                             "presenter": "bob", "reason": "manual"}),
            # Alice is short of the successor's full gross M by the
            # SATD she transferred away plus the stability fee, and
            # total supply has shrunk below M, so a fresh vault
            # tops her up -- the fungible-pool reality the engine
            # documents, exercised rather than hidden.
            ("activate_vault", {
                "vault_id": "life-4", "user": "carol",
                "hp_of_record": "grace", "mint_cents": 100_000,
                "lock_proof_id": "lock-life-4", "mint_fee_bps": 0}),
            ("transfer_satd", {"from_account": "carol",
                               "to_account": "alice",
                               "amount_cents": 20_000}),
            ("execute_force_exit", {"vault_id": "life-1b",
                                    "requester": "alice",
                                    "executed_at": T0 + 20 + W}),
        ]
        expected_rejections = {7, 14}  # breaker mint, early execute
        for index, (op, params) in enumerate(steps):
            context = f"scripted step {index}, {op}({params!r})"
            before = state
            try:
                result = getattr(ledger, op)(**params)
            except TokenLedgerError:
                self.assertIn(index, expected_rejections,
                              f"{context}: unexpected rejection")
                state = ledger.to_dict()
                self.assertEqual(canonical(state), canonical(before),
                                 f"{context}: rejection mutated state")
            else:
                self.assertNotIn(index, expected_rejections,
                                 f"{context}: expected rejection")
                ghost.apply(op, params, result)
                state = ledger.to_dict()
            assert_invariants(self, ledger, state, ghost, context)
            assert_round_trip(self, ledger, state, context)
        self.assertEqual(ledger.vault_record("life-1b")["close_reason"],
                         "force_exit")
        self.assertEqual(ledger.vault_record("life-2")["state"],
                         "CLOSED")


if __name__ == "__main__":
    unittest.main()

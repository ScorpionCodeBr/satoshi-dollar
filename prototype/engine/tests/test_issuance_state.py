"""Pause / oracle rotation / adjudicated-theft halt (item 6).

The transition tables below are the independent oracle: they are
written here from the declared rules -- DLC_ORACLE_SPEC.md section
5.4 (breaker pauses minting only; a conflicting set is failed and
the section 5.5 fallback is settlement only), section 5.1 (a new
set means a new oracle_set_id, new vaults only, fresh audit note),
the security profile ("all new issuance halts... there is no resume
method") and the choices registered in issuance_state.py where the
documents are silent -- not derived from the code under test.  Every
state x event cell is driven on a fresh ledger and a refused cell
must leave the ledger byte-identical.

Standard library only, emulation only, no funds.
"""

import copy
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from engine_store import EngineStore  # noqa: E402
from token_ledger import TokenLedger, TokenLedgerError  # noqa: E402

N = "NORMAL"
B = "PAUSED_BREAKER"
F = "PAUSED_ORACLE_SET_FAILED"
BF = "PAUSED_BREAKER_AND_ORACLE_SET_FAILED"
H = "HALTED_ADJUDICATED_THEFT"
REFUSED = "REFUSED"
TIMELOCK = 1008          # the declared policy week, restated here
MINT = 100_000


class Driver:
    """A declared-set ledger with two vaults and a sequence counter."""

    def __init__(self, declare=True):
        self.ledger = TokenLedger()
        self.seq = 0
        if declare:
            self.ledger.declare_oracle_set("set-a", "att-genesis",
                                           self.next())
        for vault in ("v1", "v2"):
            self.ledger.activate_vault(
                vault, "alice", "erin", MINT, f"lock-{vault}",
                oracle_set_id="set-a" if declare else None)

    def next(self):
        self.seq += 1
        return self.seq

    def reach(self, state, pending=False):
        led = self.ledger
        if state in (B, BF):
            led.record_breaker(True, "att-breaker", self.next())
        if state in (F, BF):
            led.record_oracle_set_failed("set-a", "att-conflict",
                                         self.next())
        if pending:
            led.announce_oracle_rotation("set-b", "audit-note-1", 100,
                                         100 + TIMELOCK, "att-rot",
                                         self.next())
        if state == H:
            led.record_adjudicated_theft("v1", "verdict-1", "tx-theft-1",
                                         self.next())
        assert led.issuance_state()["state"] == state
        return self


def events(pending):
    """Event name -> callable(driver) using the next sequence number."""
    return {
        "breaker_on": lambda d: d.ledger.record_breaker(
            True, "att-e", d.next()),
        "breaker_off": lambda d: d.ledger.record_breaker(
            False, "att-e", d.next()),
        "set_failed": lambda d: d.ledger.record_oracle_set_failed(
            "set-a", "att-e", d.next()),
        "announce": lambda d: d.ledger.announce_oracle_rotation(
            "set-c" if pending else "set-b", "audit-note-e", 200,
            200 + TIMELOCK, "att-e", d.next()),
        "activate_rotation": lambda d: d.ledger.activate_oracle_rotation(
            "set-b", 100 + TIMELOCK, "att-e", d.next()),
        "cancel_rotation": lambda d: d.ledger.cancel_oracle_rotation(
            "set-b", 101, "att-e", d.next()),
        # v2, so the halted row is the patient coalition's second
        # theft, not a double judgment of v1.
        "adjudicated_theft": lambda d: d.ledger.record_adjudicated_theft(
            "v2", "verdict-2", "tx-theft-2", d.next()),
        "declare_again": lambda d: d.ledger.declare_oracle_set(
            "set-z", "att-e", d.next()),
    }


# From the documents, no rotation pending.  The breaker touches only
# its own component; a failed set is left only by rotation, so no
# event here clears F except the terminal one; halted accepts only a
# further verdict.
EXPECTED = {
    N:  {"breaker_on": B, "breaker_off": N, "set_failed": F,
         "announce": N, "activate_rotation": REFUSED,
         "cancel_rotation": REFUSED, "adjudicated_theft": H,
         "declare_again": REFUSED},
    B:  {"breaker_on": B, "breaker_off": N, "set_failed": BF,
         "announce": B, "activate_rotation": REFUSED,
         "cancel_rotation": REFUSED, "adjudicated_theft": H,
         "declare_again": REFUSED},
    F:  {"breaker_on": BF, "breaker_off": F, "set_failed": REFUSED,
         "announce": F, "activate_rotation": REFUSED,
         "cancel_rotation": REFUSED, "adjudicated_theft": H,
         "declare_again": REFUSED},
    BF: {"breaker_on": BF, "breaker_off": F, "set_failed": REFUSED,
         "announce": BF, "activate_rotation": REFUSED,
         "cancel_rotation": REFUSED, "adjudicated_theft": H,
         "declare_again": REFUSED},
    H:  {"breaker_on": REFUSED, "breaker_off": REFUSED,
         "set_failed": REFUSED, "announce": REFUSED,
         "activate_rotation": REFUSED, "cancel_rotation": REFUSED,
         "adjudicated_theft": H, "declare_again": REFUSED},
}

# With a rotation to set-b pending (halted cannot hold one: the
# verdict drops it).  Activation replaces the set, so it clears the
# failure component and only that; one timelock at a time.
EXPECTED_PENDING = {
    N:  {"breaker_on": B, "breaker_off": N, "set_failed": F,
         "announce": REFUSED, "activate_rotation": N,
         "cancel_rotation": N, "adjudicated_theft": H,
         "declare_again": REFUSED},
    B:  {"breaker_on": B, "breaker_off": N, "set_failed": BF,
         "announce": REFUSED, "activate_rotation": B,
         "cancel_rotation": B, "adjudicated_theft": H,
         "declare_again": REFUSED},
    F:  {"breaker_on": BF, "breaker_off": F, "set_failed": REFUSED,
         "announce": REFUSED, "activate_rotation": N,
         "cancel_rotation": F, "adjudicated_theft": H,
         "declare_again": REFUSED},
    BF: {"breaker_on": BF, "breaker_off": F, "set_failed": REFUSED,
         "announce": REFUSED, "activate_rotation": B,
         "cancel_rotation": BF, "adjudicated_theft": H,
         "declare_again": REFUSED},
}

# Issuance gate, from section 5.4/5.5 and the profile: the breaker
# stops mint only, a failed set stops mint and roll, theft stops both.
EXPECTED_GATE = {N: (True, True), B: (False, True), F: (False, False),
                 BF: (False, False), H: (False, False)}


class TransitionTableTest(unittest.TestCase):
    def run_table(self, table, pending):
        cells = 0
        for state, row in table.items():
            for name, expected in row.items():
                cells += 1
                with self.subTest(state=state, event=name, pending=pending):
                    d = Driver().reach(state, pending=pending)
                    before = d.ledger.to_dict()
                    if expected == REFUSED:
                        with self.assertRaises(TokenLedgerError):
                            events(pending)[name](d)
                        self.assertEqual(d.ledger.to_dict(), before)
                    else:
                        events(pending)[name](d)
                        self.assertEqual(
                            d.ledger.issuance_state()["state"], expected)
                        self.assertTrue(d.ledger.audit())
        return cells

    def test_every_state_times_every_event(self):
        self.assertEqual(self.run_table(EXPECTED, pending=False), 40)

    def test_every_pending_state_times_every_event(self):
        self.assertEqual(
            self.run_table(EXPECTED_PENDING, pending=True), 32)

    def test_issuance_gate_per_state_and_exits_always_open(self):
        for state, (mint_ok, roll_ok) in EXPECTED_GATE.items():
            with self.subTest(state=state):
                d = Driver().reach(state)
                led = d.ledger
                mint = lambda: led.activate_vault(  # noqa: E731
                    "v3", "bob", "erin", MINT, "lock-v3",
                    oracle_set_id="set-a")
                if mint_ok:
                    mint()
                else:
                    with self.assertRaises(TokenLedgerError):
                        mint()
                roll = lambda: led.roll_vault(  # noqa: E731
                    "v2", "v2b", "lock-v2b", oracle_set_id="set-a")
                if roll_ok:
                    roll()
                else:
                    with self.assertRaises(TokenLedgerError):
                        roll()
                # Exits never pause, halted included.
                led.redeem("v1", "alice", 1_000)
                led.transfer_satd("alice", "bob", 1_000)
                self.assertTrue(led.audit())


class BreakerTest(unittest.TestCase):
    def test_no_silent_timeout_resumes_minting(self):
        d = Driver().reach(B)
        led = d.ledger
        # Attested time passing -- a forced-exit request far in the
        # future, heights elsewhere -- changes nothing.  Only the
        # declared breaker-off transition resumes.
        led.request_force_exit("v1", "alice", 2_000_000_000)
        with self.assertRaisesRegex(TokenLedgerError, "circuit breaker"):
            led.activate_vault("v3", "bob", "erin", MINT, "lock-v3",
                               oracle_set_id="set-a")
        led.record_breaker(False, "att-calm", d.next())
        led.activate_vault("v3", "bob", "erin", MINT, "lock-v3",
                           oracle_set_id="set-a")

    def test_replayed_resume_does_not_resume_a_later_pause(self):
        d = Driver()
        led = d.ledger
        led.record_breaker(True, "att-1", d.next())
        resume_seq = d.next()
        led.record_breaker(False, "att-2", resume_seq)
        led.record_breaker(True, "att-3", d.next())
        before = led.to_dict()
        # The exact old resume, delivered again: idempotent no-op,
        # still paused, nothing logged.
        result = led.record_breaker(False, "att-2", resume_seq)
        self.assertTrue(result["idempotent_replay"])
        self.assertTrue(led.breaker_active)
        self.assertEqual(led.to_dict(), before)
        # The same sequence number wearing a different payload, and
        # a gap, are refused rather than merged.
        with self.assertRaisesRegex(TokenLedgerError, "different payload"):
            led.record_breaker(False, "att-forged", resume_seq)
        with self.assertRaisesRegex(TokenLedgerError, "out of order"):
            led.record_breaker(False, "att-4", d.seq + 2)
        self.assertEqual(led.to_dict(), before)

    def test_refused_transition_consumes_no_sequence_number(self):
        d = Driver().reach(F)
        led = d.ledger
        seq = d.seq + 1
        with self.assertRaises(TokenLedgerError):
            led.record_oracle_set_failed("set-a", "att-again", seq)
        led.record_breaker(True, "att-ok", seq)   # same number, accepted
        self.assertEqual(led.issuance_state()["state"], BF)

    def test_unsequenced_events_refused_except_legacy_breaker(self):
        d = Driver()
        with self.assertRaisesRegex(TokenLedgerError, "event_seq"):
            d.ledger.record_oracle_set_failed("set-a", "att", None)
        d.ledger.record_breaker(True, "att-legacy")   # keeper path
        self.assertTrue(d.ledger.breaker_active)
        self.assertEqual(d.ledger.issuance_state()["last_event_seq"],
                         d.seq + 1)


class RotationTest(unittest.TestCase):
    def test_no_window_in_which_two_sets_issue(self):
        d = Driver().reach(N, pending=True)
        led = d.ledger
        # Pending: the new set issues nothing yet, the old still does.
        with self.assertRaisesRegex(TokenLedgerError, "not\\s+the current"):
            led.activate_vault("v3", "bob", "erin", MINT, "lock-v3",
                               oracle_set_id="set-b")
        led.activate_vault("v3", "bob", "erin", MINT, "lock-v3",
                           oracle_set_id="set-a")
        led.activate_oracle_rotation("set-b", 100 + TIMELOCK, "att-go",
                                     d.next())
        # Switched: the retired set mints and rolls nothing.
        with self.assertRaisesRegex(TokenLedgerError, "retired"):
            led.activate_vault("v4", "bob", "erin", MINT, "lock-v4",
                               oracle_set_id="set-a")
        with self.assertRaises(TokenLedgerError):
            led.roll_vault("v1", "v1b", "lock-v1b", oracle_set_id="set-a")
        led.activate_vault("v4", "bob", "erin", MINT, "lock-v4",
                           oracle_set_id="set-b")
        led.roll_vault("v1", "v1b", "lock-v1b", oracle_set_id="set-b")
        # Existing vaults keep the set they were created with.
        self.assertEqual(led.vault_record("v1")["oracle_set_id"], "set-a")
        self.assertEqual(led.vault_record("v1b")["oracle_set_id"], "set-b")
        state = led.issuance_state()
        self.assertEqual((state["oracle_epoch"],
                          state["retired_oracle_set_ids"]), (1, ["set-a"]))
        self.assertTrue(led.audit())

    def test_timelock_audit_note_and_clock(self):
        d = Driver()
        led = d.ledger
        with self.assertRaisesRegex(TokenLedgerError, "timelock"):
            led.announce_oracle_rotation("set-b", "note", 100,
                                         100 + TIMELOCK - 1, "att",
                                         d.seq + 1)
        with self.assertRaises(TokenLedgerError):   # no audit note named
            led.announce_oracle_rotation("set-b", "", 100,
                                         100 + TIMELOCK, "att", d.seq + 1)
        led.announce_oracle_rotation("set-b", "note", 100, 100 + TIMELOCK,
                                     "att", d.next())
        with self.assertRaisesRegex(TokenLedgerError, "timelocked until"):
            led.activate_oracle_rotation("set-b", 100 + TIMELOCK - 1,
                                         "att", d.seq + 1)
        with self.assertRaisesRegex(TokenLedgerError, "no other set rides"):
            led.activate_oracle_rotation("set-c", 100 + TIMELOCK, "att",
                                         d.seq + 1)
        with self.assertRaisesRegex(TokenLedgerError, "regresses"):
            led.cancel_oracle_rotation("set-b", 99, "att", d.seq + 1)
        with self.assertRaisesRegex(TokenLedgerError, "no cancel"):
            led.cancel_oracle_rotation("set-b", 100 + TIMELOCK, "att",
                                       d.seq + 1)
        led.activate_oracle_rotation("set-b", 100 + TIMELOCK, "att",
                                     d.next())
        with self.assertRaisesRegex(TokenLedgerError, "retired"):
            led.announce_oracle_rotation("set-a", "note-2",
                                         100 + TIMELOCK,
                                         100 + 2 * TIMELOCK, "att",
                                         d.seq + 1)

    def test_failed_set_left_only_by_completed_rotation(self):
        d = Driver().reach(F, pending=True)
        led = d.ledger
        # No resume event exists to forge: breaker-off, redeclaration
        # and cancellation all leave the failure standing.
        led.record_breaker(False, "att-calm", d.next())
        self.assertEqual(led.issuance_state()["state"], F)
        led.cancel_oracle_rotation("set-b", 101, "att-x", d.next())
        with self.assertRaisesRegex(TokenLedgerError, "settlement only"):
            led.activate_vault("v3", "bob", "erin", MINT, "lock-v3",
                               oracle_set_id="set-a")
        led.announce_oracle_rotation("set-b", "note-2", 200,
                                     200 + TIMELOCK, "att", d.next())
        led.activate_oracle_rotation("set-b", 200 + TIMELOCK, "att",
                                     d.next())
        self.assertEqual(led.issuance_state()["state"], N)
        led.activate_vault("v3", "bob", "erin", MINT, "lock-v3",
                           oracle_set_id="set-b")


class TheftHaltTest(unittest.TestCase):
    def test_halt_is_terminal_exits_open_second_verdict_records(self):
        d = Driver().reach(N, pending=True)
        led = d.ledger
        led.record_adjudicated_theft("v1", "verdict-1", "tx-1", d.next())
        state = led.issuance_state()
        self.assertEqual(state["state"], H)
        self.assertIsNone(state["pending_rotation"])  # dropped, not kept
        with self.assertRaisesRegex(TokenLedgerError, "no resume"):
            led.activate_vault("v3", "bob", "erin", MINT, "lock-v3",
                               oracle_set_id="set-a")
        with self.assertRaises(TokenLedgerError):
            led.roll_vault("v2", "v2b", "lock-v2b", oracle_set_id="set-a")
        with self.assertRaisesRegex(TokenLedgerError, "already judged"):
            led.record_adjudicated_theft("v1", "verdict-1b", "tx-1b",
                                         d.seq + 1)
        led.record_adjudicated_theft("v2", "verdict-2", "tx-2", d.next())
        self.assertEqual(len(led.issuance_state()["theft_incidents"]), 2)
        # Holders are never frozen by the halt.
        led.redeem("v1", "alice", 1_000)
        led.request_force_exit("v2", "alice", 1_800_000_000)
        led.execute_force_exit("v2", "alice",
                               1_800_000_000 + 7 * 24 * 3600)
        self.assertTrue(led.audit())

    def test_verdict_on_unknown_vault_halts_nothing(self):
        d = Driver()
        before = d.ledger.to_dict()
        with self.assertRaisesRegex(TokenLedgerError, "unknown vault"):
            d.ledger.record_adjudicated_theft("ghost", "verdict", "tx",
                                              d.seq + 1)
        self.assertEqual(d.ledger.to_dict(), before)

    def test_concurrent_events_one_order_wins(self):
        # Rotation activation and a verdict racing for the same
        # sequence number: whichever lands, the other is a conflict,
        # and re-issued in order the verdict still halts.
        d = Driver().reach(N, pending=True)
        led = d.ledger
        seq = d.seq + 1
        led.activate_oracle_rotation("set-b", 100 + TIMELOCK, "att", seq)
        with self.assertRaisesRegex(TokenLedgerError, "different payload"):
            led.record_adjudicated_theft("v1", "verdict-1", "tx-1", seq)
        led.record_adjudicated_theft("v1", "verdict-1", "tx-1", seq + 1)
        self.assertEqual(led.issuance_state()["state"], H)


class RegimeAndPersistenceTest(unittest.TestCase):
    def test_undeclared_regime_stated_and_theft_still_halts(self):
        d = Driver(declare=False)
        led = d.ledger
        self.assertIsNone(led.issuance_state()["oracle_set_id"])
        with self.assertRaisesRegex(TokenLedgerError, "never\\s+declared"):
            led.activate_vault("v3", "bob", "erin", MINT, "lock-v3",
                               oracle_set_id="set-a")
        with self.assertRaises(TokenLedgerError):
            led.announce_oracle_rotation("set-b", "note", 0, TIMELOCK,
                                         "att", 1)
        with self.assertRaises(TokenLedgerError):
            led.declare_oracle_set("set-a", "att-late", 1)
        led.record_adjudicated_theft("v1", "verdict-1", "tx-1", 1)
        with self.assertRaisesRegex(TokenLedgerError, "halted"):
            led.activate_vault("v3", "bob", "erin", MINT, "lock-v3")
        led.redeem("v2", "alice", 1_000)

    def test_exact_replay_of_genesis_declaration_is_idempotent(self):
        d = Driver()    # declared at seq 1, vaults since
        before = d.ledger.to_dict()
        result = d.ledger.declare_oracle_set("set-a", "att-genesis", 1)
        self.assertTrue(result["idempotent_replay"])
        self.assertEqual(d.ledger.to_dict(), before)

    def test_round_trip_and_tamper_refusal(self):
        d = Driver().reach(H)
        data = d.ledger.to_dict()
        restored = TokenLedger.from_dict(copy.deepcopy(data))
        self.assertEqual(restored.to_dict(), data)
        with self.assertRaises(TokenLedgerError):
            restored.activate_vault("v3", "bob", "erin", MINT, "lock-v3",
                                    oracle_set_id="set-a")
        for tamper in (
                lambda x: x["issuance"].__setitem__("state", N),
                lambda x: x["issuance"].__setitem__("theft_incidents", []),
                lambda x: x.__setitem__("breaker_active", True),
                lambda x: x["issuance"].__setitem__("last_event_seq", 0)):
            forged = copy.deepcopy(data)
            tamper(forged)
            with self.assertRaises(TokenLedgerError):
                TokenLedger.from_dict(forged)

    def test_store_restart_mid_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "engine-state.json")
            store = EngineStore.open(path)
            store.transact(lambda b: b.ledger.declare_oracle_set(
                "set-a", "att-genesis", 1))
            store.transact(lambda b: b.ledger.announce_oracle_rotation(
                "set-b", "audit-note-1", 100, 100 + TIMELOCK, "att", 2))
            store.transact(lambda b: b.ledger.record_oracle_set_failed(
                "set-a", "att-conflict", 3))
            store.close()                       # crash/restart here
            store = EngineStore.open(path)
            state = store.bridge.ledger.issuance_state()
            self.assertEqual(state["state"], F)
            self.assertEqual(
                state["pending_rotation"]["effective_block"],
                100 + TIMELOCK)
            # Replay protection survived the restart too.
            replay = store.transact(
                lambda b: b.ledger.record_oracle_set_failed(
                    "set-a", "att-conflict", 3))
            self.assertTrue(replay["idempotent_replay"])
            with self.assertRaises(TokenLedgerError):
                store.transact(lambda b: b.ledger.activate_oracle_rotation(
                    "set-b", 100 + TIMELOCK - 1, "att-early", 4))
            store.transact(lambda b: b.ledger.activate_oracle_rotation(
                "set-b", 100 + TIMELOCK, "att-go", 4))
            store.close()
            store = EngineStore.open(path)
            state = store.bridge.ledger.issuance_state()
            self.assertEqual((state["state"], state["oracle_set_id"]),
                             (N, "set-b"))
            store.close()


if __name__ == "__main__":
    unittest.main()

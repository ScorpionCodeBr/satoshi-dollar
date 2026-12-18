"""Combined stress tier, labelled emulation: everything at once.

The neighbouring suites each prove one failure in isolation --
breaker, failed set, theft halt, crash settlement, reservation,
rotation, FIFO compulsion, restart.  A real crisis does not queue
them.  This suite runs few, strong, named combinations end to end
and checks the books after *every* step against an oracle kept
here, from what the test itself put in and was paid out: no
producer formula is called for an expected number.

Invariants, after every step, to the satoshi and the cent:

- pool satoshis == escrow satoshis in - payout satoshis out
  (no coin created, none lost, none paid twice);
- pool claim cents == obligation cents in - net cents paid;
- SATD supply == cents minted - net cents paid (a redeem fee is
  credited to the fund and pools whole, so only the net leaves);
- every payout is the floored pro-rata pool of its snapshot, each
  share within one satoshi of the exact rational share
  (``check_pool``, the exits suite's independent check);
- a refusal barrage mid-crisis moves nothing at all: state before
  equals state after, sequence and nullifiers included.

Named here, not hidden: this is stress *exercise* of the wired
emulation.  When it was written the 6-of-7 booking rule was
unwired for a structural reason -- no tier in the record, no
breaker-at-time evidence; that evidence and tier were wired later
the same day (``breaker_evidence.py``,
``test_breaker_evidence.py``), and the records below carry a calm
reference hour at their own price, because this suite's crisis is
the attested breaker, the loss and the run, not an hour-over-hour
move measured against the previous hour.  The 900-second window
stays unwired: its ``delta_intra`` endpoints are signed by nobody
today.  Prices below are test
numbers, the chain is 8-bit emulation, custody is still the guards,
and no L2, wrapped-BTC design or roster-succession rule is chosen
or presupposed.  No real money, no mainnet, no deploy, no token.
"""

import os
import sys
import tempfile
import unittest
from fractions import Fraction

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from engine_rotation import QUORUM_CONTINUITY, WiredRotationEngine  # noqa: E402
from engine_wiring import WiringRefused  # noqa: E402
from test_engine_exits import USER2, ExitWorld, check_pool, fee_for  # noqa: E402
from test_engine_live_redeem import oracle_split  # noqa: E402
from test_engine_rotation import RotationWorld  # noqa: E402
from test_engine_wiring import MINT, PRICE, USER, ceil_div, vault_id  # noqa: E402

HALF = PRICE // 2


class Books:
    """The independent ledger: only what the test put in and got out."""

    def __init__(self, case, world):
        self.case, self.world = case, world
        self.minted = self.sats_in = self.obligation_in = 0
        self.payouts = []

    def check(self, label):
        exits = self.world.system.exit_state()
        paid_sats = sum(p["sats"] for p in self.payouts)
        paid_net = sum(p["net_cents"] for p in self.payouts)
        self.case.assertEqual(exits["pool_sats"],
                              self.sats_in - paid_sats, label)
        self.case.assertEqual(exits["pool_claim_cents"],
                              self.obligation_in - paid_net, label)
        self.case.assertEqual(
            self.world.system.state()["satd_supply_cents"],
            self.minted - paid_net, label)
        self.case.assertGreaterEqual(exits["pool_sats"], 0, label)
        self.case.assertGreaterEqual(exits["pool_claim_cents"], 0, label)
        # One nullifier per payout, never a repeat.
        nullifiers = [p["nullifier"] for p in self.payouts]
        self.case.assertEqual(len(set(nullifiers)), len(nullifiers), label)
        self.case.assertEqual(sorted(nullifiers),
                              exits["paid_nullifiers"], label)
        return exits

    def paid(self, label, payouts, sats_before=None, claims_before=None):
        if sats_before is None:      # snapshot is the pool as it stood
            sats_before = self.sats_in - sum(p["sats"]
                                             for p in self.payouts)
            claims_before = self.obligation_in - sum(
                p["net_cents"] for p in self.payouts)
        check_pool(self.case, sats_before, claims_before, payouts)
        self.payouts.extend(payouts)
        return self.check(label)


def crash_sats():
    """80% of par at half price: a real, booked shortfall."""
    return ceil_div(MINT * 100_000_000, HALF) * 4 // 5


class CrisisAndRecoveryTests(unittest.TestCase):
    def test_breaker_crash_reservation_failure_rotation_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "wired.json")
            w = RotationWorld(path=path)
            books = Books(self, w)
            w.mint(vault=1, seq=1)
            w.mint(vault=2, seq=2, recipient=USER2)
            w.mint(vault=3, seq=3)
            books.minted = 3 * MINT
            books.check("three births")

            # The breaker falls, then the price does.  Births stop;
            # a crash settlement books its real loss anyway.
            w.system.record_breaker(True, "breaker:test")
            record, tx = w.prepare(vault=4, seq=w.system.next_seq)
            with self.assertRaises(WiringRefused):
                w.system.mint(record, w.l1.blocks, w.proof(tx))
            out, _, _ = w.settle(vault=1, price=HALF, sats=crash_sats())
            self.assertEqual(out["sats"], 1_600_000)
            self.assertEqual(out["global_loss_added_cents"], 20_000)
            books.sats_in += out["sats"]
            books.obligation_in += MINT
            books.check("crash escrow under breaker")

            # One holder queues the forced exit; the others run at
            # the unreserved remainder in one concurrent batch.
            locked, _ = w.lock_exit(cents=40_000)
            anchor, request = w.anchor_and_request(locked["lock_id"])
            self.assertEqual(books.check("reserved")["reserved_cents"],
                             40_000)
            batch = w.burn([{"who": USER, "cents": 20_001, "dest": "l1-a"},
                            {"who": USER2, "cents": 17_777, "dest": "l1-b"}])
            books.paid("concurrent run", batch["payouts"])

            # Refusal barrage, mid-crisis: one cent into the
            # reservation, a replayed nonce, the forced exit a
            # window early.  Nothing may move, sequence included.
            before = w.system.state()
            with self.assertRaises(WiringRefused):   # 22,222 unreserved
                w.burn([{"who": USER2, "cents": 22_223}])
            with self.assertRaises(WiringRefused):   # nonce already paid
                w.burn([{"who": USER, "cents": 1_000, "nonce": 1}])
            with self.assertRaises(WiringRefused):   # window not run
                w.execute(locked["lock_id"], anchor, request)
            self.assertEqual(w.system.state(), before)

            # The set fails under the breaker.  Rotation is announced
            # by the outgoing quorum; exits stay open for the whole
            # 1,008-block window, and the lock taken under the dead
            # set pays under its successor, at the impaired rate.
            w.fail_set()
            _, certificate = w.announce()
            books.paid("exit inside the timelock",
                       w.burn([{"who": USER2, "cents": 10_000}])["payouts"])
            w.mine(certificate["effective_block"] - w.tip)
            w.activate()
            books.check("switch moved no money")
            result = w.execute(locked["lock_id"], anchor, request)
            self.assertEqual(books.paid("forced exit paid",
                                        [result["payout"]])
                             ["reserved_cents"], 0)
            with self.assertRaises(WiringRefused):   # never twice
                w.execute(locked["lock_id"], anchor, request)

            # Still crashed: a claim past the pool compels exactly
            # the FIFO head (vault 2, genesis roster, half price),
            # split to the satoshi by the test's own waterfall, and
            # the payout rides the combined, impaired pool.
            holder = oracle_split(HALF)["holder"]
            sats_before = books.sats_in - sum(p["sats"]
                                              for p in books.payouts)
            claims_before = books.obligation_in - sum(
                p["net_cents"] for p in books.payouts)
            settlement, tx = w.prepare_settlement(2, price=HALF)
            out, _ = w.redeem_live([(settlement, tx)], who=USER2,
                                   cents=50_000)
            self.assertEqual([s["vault_id"] for s in out["settlements"]],
                             [vault_id(2)])
            self.assertEqual(out["settlements"][0]["sats"], holder)
            books.sats_in += holder
            books.obligation_in += MINT
            books.paid("compelled in the crash", out["payouts"],
                       sats_before + holder, claims_before + MINT)

            # Recovery is a birth under the successor once the
            # breaker lifts -- and a restart replays none of it.
            w.system.record_breaker(False, "breaker:off")
            w.mint(vault=5, seq=w.system.next_seq, recipient=USER2)
            books.minted += MINT
            books.check("successor birth")
            state = w.system.state()
            w.system = WiredRotationEngine(
                path=path, rotation_rule=QUORUM_CONTINUITY,
                clock=w.operator_clock, **w.cfg)
            self.assertEqual(w.system.state(), state)
            books.check("restart, same books")
            with self.assertRaises(WiringRefused):   # paid nonce, again
                w.burn([{"who": USER2, "cents": 1_000, "nonce": 0}])
            self.assertEqual(w.system.state(), state)
            print(f"\ncrisis: {books.sats_in} sats in, "
                  f"{sum(p['sats'] for p in books.payouts)} paid in "
                  f"{len(books.payouts)} payouts, pool "
                  f"{state['exits']['pool_sats']} sats / "
                  f"{state['exits']['pool_claim_cents']} claim cents, "
                  f"supply {state['satd_supply_cents']}")


class BankRunTests(unittest.TestCase):
    def _world(self):
        w = ExitWorld()
        books = Books(self, w)
        w.mint(vault=1, seq=1)
        w.mint(vault=2, seq=2, recipient=USER2)
        books.minted = 2 * MINT
        out, _, _ = w.settle(vault=1, price=HALF, sats=crash_sats())
        books.sats_in += out["sats"]
        books.obligation_in += MINT
        out, _, _ = w.settle(vault=2)            # par, mixed pool
        books.sats_in += out["sats"]
        books.obligation_in += MINT
        # Terminal theft halt on top of the impairment: births are
        # dead for good and the run below is still nobody's prisoner.
        seq = w.system.state()["issuance"]["next_event_seq"]
        w.system.record_adjudicated_theft(vault_id(2), "verdict:test",
                                          "cd" * 32, seq)
        books.check("impaired and halted")
        return w, books

    def test_order_pays_nobody_and_the_pool_ends_exact(self):
        # Same four claims, two orders and groupings.  Floored pools
        # may differ by the flooring and nothing else, neither order
        # may beat the one-batch exact pool, and the rate left behind
        # never falls: leaving first is not an advantage, measured.
        claims = [(USER, 30_001), (USER2, 17_777),
                  (USER, 50_000), (USER2, 60_001)]
        net = sum(c - fee_for(c) for _, c in claims)
        totals = []
        for order in (0, 1):
            w, books = self._world()
            sats, obligation = books.sats_in, books.obligation_in
            rate = Fraction(sats, obligation)
            if order == 0:
                batches = [claims[:2], claims[2:3], claims[3:]]
            else:
                batches = [[claims[3]], [claims[2]],
                           [claims[1]], [claims[0]]]
            for batch in batches:
                out = w.burn([{"who": who, "cents": cents,
                               "dest": f"l1-{who[:6]}"}
                              for who, cents in batch])
                exits = books.paid(f"order {order}", out["payouts"])
                left = Fraction(exits["pool_sats"],
                                exits["pool_claim_cents"])
                self.assertGreaterEqual(left, rate)   # no first mover
                rate = left
            paid = sum(p["sats"] for p in books.payouts)
            one_batch = sats * net // obligation
            self.assertLessEqual(paid, one_batch)
            self.assertGreaterEqual(paid, one_batch - len(batches))
            totals.append(paid)

            # To exhaustion: every holder cent left leaves, the
            # residual is exactly the mint- and redeem-fee claim
            # cents the design keeps pooled, and one cent more is
            # refused.  Nothing negative, nothing invented.
            rest = [(USER, w.system.satd_balance(f"xonly:{USER}")),
                    (USER2, w.system.satd_balance(f"xonly:{USER2}"))]
            self.assertEqual([c for _, c in rest], [19_899, 22_122])
            out = w.burn([{"who": who, "cents": cents,
                           "dest": f"l1-{who[:6]}"} for who, cents in rest])
            exits = books.paid("exhaustion", out["payouts"])
            fees = sum(p["fee_cents"] for p in books.payouts)
            self.assertEqual(exits["pool_claim_cents"],
                             2 * fee_for(MINT) + fees)
            self.assertGreater(exits["pool_sats"], 0)  # fee sats, pooled
            with self.assertRaises(WiringRefused):
                w.burn([{"who": USER, "cents": 1}])
            books.check("ended exact")
            print(f"\nbank run order {order}: {sats} sats in, four "
                  f"claims paid {paid}, residual {exits['pool_sats']} "
                  f"sats / {exits['pool_claim_cents']} fee claim cents")
        self.assertLessEqual(abs(totals[0] - totals[1]), 4)


if __name__ == "__main__":
    unittest.main()

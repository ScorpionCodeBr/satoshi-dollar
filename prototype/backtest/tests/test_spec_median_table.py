#!/usr/bin/env python3
"""The median-robustness table, audited row by row against the code.

The stress-line round (``stress_false_positives_backtest.py``) found
that the spec's round "two bad sources can drag it up to 1.00%" is
not the cap: with honest sources equal and a 1% discard tolerance
``t``, the drag supremum is ``t/(1-t)`` up and ``t/(1+t)`` down.
This file corrects nothing by itself; it is the lock that keeps the
corrected documents honest, and the audit of the whole table the
correction came from. That audit found three siblings of the same
drift, all now pinned here:

* the spec's table still attested the 2-of-4 -2% row through the
  fallback retired on 2026-12-17 (the code refuses it);
* the spec's section 5.2 still said, in the present tense, that a
  +0.56% push on a spread honest set "attests +0.84%" -- two
  survivors is no price since the same remediation;
* "2-2 more than 2% apart empties the set" was off by the same
  asymmetry: the clusters must sit more than 2.0202% apart,
  measured from the lower cluster.

Method, so this is not circular: the caps are re-derived from the
oracle's own ``DISCARD_TOL`` in exact fractions, then both
implementations (``simulate.py`` and the oracle) are *executed*
just inside and just outside each boundary, with three and four
sources present and with unequal bad sources on a grid. The
published tables are parsed out of the markdown and every row is
recomputed; a row the code refuses may not print a price. What
this does not prove: anything about an honest spread moving the
cap (the cap assumes honest sources equal, and the documents must
say so), venue behavior, or a dollar cost of moving a source.

No network, no real funds.
"""
import re
import sys
import unittest
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(ROOT))
import simulate  # noqa: E402
import stress_false_positives_backtest as sf  # noqa: E402
import twap_backtest as tb  # noqa: E402

ORACLE = tb.oracle
H = 90_000.0
EPS = 1e-9


def docs():
    return {name: (ROOT / name).read_text(encoding="utf-8") for name in
            ("WHITEPAPER.md", "WHITEPAPER.pt-BR.md", "DLC_ORACLE_SPEC.md",
             "simulate.py")}


def attest(values):
    """(price or None) from simulate.py; the oracle must agree."""
    try:
        price = simulate.attested_median(list(values))[0]
    except simulate.SourceDisagreementError:
        price = None
    try:
        other = ORACLE.attested_median(
            {f"s{i}": v for i, v in enumerate(values)})[0]
    except ORACLE.SourceDisagreementError:
        other = None
    if (price is None) != (other is None) or (
            price is not None and abs(price - other) > 1e-6):
        raise AssertionError(
            f"simulate {price} and oracle {other} disagree on {values}")
    return price


class CapRederivedFromTheCode(unittest.TestCase):
    def test_caps_come_from_the_oracle_tolerance(self):
        tol = Fraction(ORACLE.DISCARD_TOL).limit_denominator(10**6)
        self.assertEqual(tol, Fraction(1, 100))
        up, down = tol / (1 - tol), tol / (1 + tol)
        self.assertEqual((up, down), sf.drag_caps())
        self.assertEqual(f"{float(up):.4%}", "1.0101%")
        self.assertEqual(f"{float(down):.4%}", "0.9901%")
        # The push that buys the cap, four sources present: twice
        # the drag, because the median is the mean of the middle two.
        self.assertEqual(f"{float(2 * up):.4%}", "2.0202%")
        self.assertEqual(f"{float(2 * down):.4%}", "1.9802%")

    def test_boundary_executed_three_and_four_sources(self):
        up, down = (float(c) for c in sf.drag_caps())
        # Four present: bad pair pushed twice the drag. Three
        # present (two bad): the push is the drag itself. Just
        # inside attests at the cap; just outside refuses instead
        # of moving further -- in both implementations (attest()
        # cross-checks them on every call).
        for n_honest, push_up, push_down in (
                (2, 2 * up, 2 * down), (1, up, down)):
            for sign, push, cap in ((1, push_up, up), (-1, push_down, down)):
                inside = H * (1 + sign * push * (1 - EPS))
                outside = H * (1 + sign * push * (1 + 1e-6))
                price = attest([H] * n_honest + [inside] * 2)
                self.assertIsNotNone(price, (n_honest, sign))
                self.assertAlmostEqual(price / H - 1, sign * cap, places=7)
                self.assertIsNone(
                    attest([H] * n_honest + [outside] * 2), (n_honest, sign))

    def test_cap_is_a_supremum_in_the_float_code(self):
        # The documents call it a supremum, not a maximum: the
        # exactly constructed boundary is refused by the binary
        # float comparison in both implementations, up and down.
        self.assertIsNone(attest([H, H, H * 101 / 99, H * 101 / 99]))
        self.assertIsNone(attest([H, H, H * 99 / 101, H * 99 / 101]))
        self.assertIsNone(attest([H, H / 0.99, H / 0.99]))
        self.assertIsNone(attest([H, H / 1.01, H / 1.01]))

    def test_unequal_bad_sources_never_beat_the_cap(self):
        up, down = (float(c) for c in sf.drag_caps())
        best = worst = 0.0
        for i in range(-40, 41):
            for j in range(-40, 41):
                price = attest([H, H, H * (1 + i / 1000),
                                H * (1 + j / 1000)])
                if price is None:
                    continue
                best = max(best, price / H - 1)
                worst = min(worst, price / H - 1)
        self.assertLessEqual(best, up + 1e-12)
        self.assertGreaterEqual(worst, -down - 1e-12)
        self.assertGreater(best, 0.0099)   # the grid reaches the cap's
        self.assertLess(worst, -0.0094)     # neighborhood, not empty air

    def test_two_two_threshold_is_2_0202_not_2(self):
        # Clusters exactly 2% apart (from the lower one) still
        # attest; past 101/99 the set empties.
        self.assertIsNotNone(attest([H, H, H * 1.02, H * 1.02]))
        self.assertIsNotNone(attest([H, H, H * 101 / 99 * (1 - EPS)] * 1
                                    + [H * 101 / 99 * (1 - EPS)]))
        self.assertIsNone(attest([H, H, H * 101 / 99 * (1 + 1e-6),
                                  H * 101 / 99 * (1 + 1e-6)]))


ROW = re.compile(
    r"^\| (\d) (?:of|de) 4 \| ([+-]\d+)% \| ([^|]+) \| ([^|]+) \|",
    re.MULTILINE)


class PublishedTableAgainstTheCode(unittest.TestCase):
    def test_every_row_recomputed(self):
        seen = {}
        for name, text in docs().items():
            if name == "simulate.py":
                continue
            rows = ROW.findall(text)
            self.assertGreaterEqual(len(rows), 5, name)
            seen[name] = {(int(n), int(p)) for n, p, _, _ in rows}
            for n_bad, push, price_cell, drag_cell in rows:
                n_bad, push = int(n_bad), int(push) / 100
                values = [H] * (4 - n_bad) + [H * (1 + push)] * n_bad
                price = attest(values)
                cell = price_cell.strip().strip("*")
                if price is None:
                    # The stale spec row printed $89,100 here, through
                    # a fallback the code retired on 2026-12-17.
                    self.assertIn(cell, ("no price", "sem preço"),
                                  (name, n_bad, push, cell))
                    self.assertEqual(drag_cell.strip(), "—")
                else:
                    printed = float(re.sub(r"[^\d]", "", cell))
                    self.assertAlmostEqual(printed, price, places=6,
                                           msg=(name, n_bad, push))
                    drag = drag_cell.strip().rstrip("%").replace(",", ".")
                    self.assertAlmostEqual(
                        float(drag) / 100, price / H - 1, places=6,
                        msg=(name, n_bad, push))
        # The spec keeps the -2% row the whitepaper tells in prose.
        self.assertIn((2, -2), seen["DLC_ORACLE_SPEC.md"])

    def test_corrected_constants_printed_and_stale_ones_gone(self):
        text = docs()
        for name in ("WHITEPAPER.md", "DLC_ORACLE_SPEC.md", "simulate.py"):
            for constant in ("1.0101%", "0.9901%", "2.0202%"):
                self.assertTrue(constant in text[name], (name, constant))
        for constant in ("1,0101%", "0,9901%", "2,0202%"):
            self.assertTrue(constant in text["WHITEPAPER.pt-BR.md"], constant)
        stale = {
            "WHITEPAPER.md": ("drag the attested price by up to 1.00%",
                              "two cost up to 1.00%", "2: up to 1.00%",
                              "2-2 more than 2% apart"),
            "WHITEPAPER.pt-BR.md": ("em até 1,00% sem acionar",
                                    "duas custam até 1,00%",
                                    "2: até 1,00%", "mais de 2% de distância"),
            "DLC_ORACLE_SPEC.md": ("set emptied — fallback",
                                   "middle source +0.56% attests +0.84%",
                                   "2-2 more than 2% apart"),
            "simulate.py": ("drag the attested price by up to 1.00%",
                            "can drag it 1.00% without tripping"),
        }
        for name, phrases in stale.items():
            flat = " ".join(text[name].split())
            for phrase in phrases:
                self.assertNotIn(phrase, flat, (name, phrase))
        # The spec's wrapped "up to 1.00%" cap, checked flattened.
        self.assertNotIn("two can drag it up to 1.00%",
                         " ".join(text["DLC_ORACLE_SPEC.md"].split()))

    def test_cap_assumption_stated_where_the_cap_is(self):
        # Honest sources equal is an assumption, not a fact about
        # venues; both documents must carry it next to the number.
        text = docs()
        self.assertTrue("honest sources equal" in " ".join(text["WHITEPAPER.md"].split()), "WHITEPAPER.md")
        self.assertTrue("honest sources equal" in " ".join(text["DLC_ORACLE_SPEC.md"].split()), "spec")
        self.assertTrue("fontes honestas iguais" in " ".join(text["WHITEPAPER.pt-BR.md"].split()), "pt-BR")

    def test_frozen_and_spread_corners_recomputed(self):
        # Two frozen in a crash: no price; the old fallback's
        # numbers, recomputed rather than copied.
        self.assertIsNone(attest([63_000, 63_000, 90_000, 90_000]))
        self.assertEqual(attest([63_000, 63_000, 63_000, 90_000]), 63_000)
        median = (63_000 + 90_000) / 2
        self.assertEqual(f"{13_500 / median:.2%}", "17.65%")
        self.assertEqual(f"{median / 63_000 - 1:.2%}", "21.43%")
        # Honest spread, middle pushed +0.56%: two survivors, no
        # price now; the old two-survivor median was +0.84%.
        self.assertIsNone(attest([89_000, 90_000 * 1.0056, 91_000]))
        old = (90_000 * 1.0056 + 91_000) / 2
        self.assertEqual(f"{old / H - 1:.2%}", "0.84%")
        # The +5% pair's old fallback and the honest source's
        # distance when three own the median at +2%.
        self.assertEqual((H + H * 1.05) / 2, 92_250)
        self.assertEqual(f"{1_800 / 91_800:.2%}", "1.96%")
        self.assertEqual(f"{900 / 90_900:.2%}", "0.99%")
        self.assertEqual(f"{900 / 89_100:.2%}", "1.01%")
        for name in ("WHITEPAPER.md", "DLC_ORACLE_SPEC.md"):
            for constant in ("17.65%", "21.43%", "0.84%", "92,250"):
                if name == "DLC_ORACLE_SPEC.md" and constant == "17.65%":
                    continue    # the spec never printed that distance
                self.assertTrue(constant in docs()[name], (name, constant))

    def test_one_and_three_bad_sources_as_printed(self):
        for push in (0.02, 0.05, 0.5, 5.0, -0.05, -0.99):
            self.assertEqual(attest([H, H, H, H * (1 + push)]), H, push)
        for push in (0.02, 0.05, -0.05):
            price = attest([H] + [H * (1 + push)] * 3)
            self.assertAlmostEqual(price / H - 1, push, places=9)


if __name__ == "__main__":
    unittest.main()

"""Crash-month TWAP provenance gate and pinned measurements.

Pinned numbers are what the committed three-source snapshots
measured under the March 2020 engine imported unchanged; a changed
snapshot, oracle rule or leg rule must fail loudly and be
re-measured, never nudged -- and never quoted as the four-source
price. The engine's own arithmetic is hand-checked in
test_twap_backtest.py; the independent ties here are source A
against the pinned 4h closes (per month, in the pins) and the
selection ranking recomputed from that pinned series.
"""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import crash_months_backtest as cm  # noqa: E402

RUN = cm.run_all()  # one measurement for the whole suite

PINNED = {'ranking': [{'month': '2020-03',
              'ratio': 0.5256310858224156,
              'entry_s': 1583539200,
              'trough_s': 1584057600},
             {'month': '2022-06',
              'ratio': 0.6318385411858181,
              'entry_s': 1654977600,
              'trough_s': 1655582400},
             {'month': '2021-05',
              'ratio': 0.6726587096805592,
              'entry_s': 1620835200,
              'trough_s': 1621440000},
             {'month': '2026-12',
              'ratio': 0.6903675819996332,
              'entry_s': 1796126400,
              'trough_s': 1796486400},
             {'month': '2026-11',
              'ratio': 0.6990766760470012,
              'entry_s': 1795982400,
              'trough_s': 1796486400},
             {'month': '2022-05',
              'ratio': 0.7121552437505116,
              'entry_s': 1651737600,
              'trough_s': 1652342400},
             {'month': '2024-07',
              'ratio': 0.7378555996183387,
              'entry_s': 1722254400,
              'trough_s': 1722859200},
             {'month': '2022-11',
              'ratio': 0.7425087236373149,
              'entry_s': 1667620800,
              'trough_s': 1668038400},
             {'month': '2026-01',
              'ratio': 0.7431747323336424,
              'entry_s': 1769731200,
              'trough_s': 1770336000},
             {'month': '2021-02',
              'ratio': 0.7471875730766064,
              'entry_s': 1613937600,
              'trough_s': 1614528000}],
 'months': {'2021-05': {'sha': '225faab18516bd5647a659817f2181000a78af75776e22e1f61575fb9e8f75cf',
                        'grid': 44701,
                        'samples': 44615,
                        'insuff': 0,
                        'contested_n': 86,
                        'contested': {'contested_minutes': 86,
                                      'outliers': {'A': 16,
                                                   'A+D': 5,
                                                   'B': 63,
                                                   'D': 2},
                                      'usd_pair_within_tolerance': 16,
                                      'worst_spread_frac': 0.07693774160472522,
                                      'worst_spread_s': 1621443060},
                        'hours': 744,
                        'attested': 737,
                        'refused': 7,
                        'refused_ends': [1620867600,
                                         1620871200,
                                         1621429200,
                                         1621432800,
                                         1621436400,
                                         1621443600,
                                         1621447200],
                        'stress': 0,
                        'breaker': 0,
                        'breaker_unknown': 3,
                        'gap_h': 4,
                        'max_hour_move': 0.077416,
                        'tie': {'compared': 187,
                                'divergences': 0,
                                'missing_minute': 0},
                        'worst_lag': 1.043873,
                        'trigger': {'censored': 0,
                                    'tbm': 23,
                                    'summary': {'legs': 569,
                                                'trigger_exits': 26,
                                                'maturity_exits': 543,
                                                'floor_legs': 0,
                                                'below_floor_legs': 0,
                                                'cap_legs': 0,
                                                'worst_exit_ratio': 0.675733,
                                                'worst_exit_entry_s': 1621184400,
                                                'worst_exit_s': 1621789200,
                                                'worst_ratio': 0.675733,
                                                'worst_entry_s': 1621184400,
                                                'worst_s': 1621789200,
                                                'best_ratio': 1.258555,
                                                'minute_floor_legs': 0,
                                                'worst_minute_ratio': 0.550264,
                                                'worst_minute_entry_s': 1620842400,
                                                'worst_minute_s': 1621429800},
                                    'worst_holder': 0.957971,
                                    'delayed': 2,
                                    'worst_delay': 7200},
                        'maturity_only': {'censored': 0,
                                          'tbm': 0,
                                          'summary': {'legs': 569,
                                                      'trigger_exits': 0,
                                                      'maturity_exits': 569,
                                                      'floor_legs': 0,
                                                      'below_floor_legs': 0,
                                                      'cap_legs': 0,
                                                      'worst_exit_ratio': 0.65919,
                                                      'worst_exit_entry_s': 1620831600,
                                                      'worst_exit_s': 1621440000,
                                                      'worst_ratio': 0.65919,
                                                      'worst_entry_s': 1620831600,
                                                      'worst_s': 1621440000,
                                                      'best_ratio': 1.258555,
                                                      'minute_floor_legs': 0,
                                                      'worst_minute_ratio': 0.535092,
                                                      'worst_minute_entry_s': 1620831600,
                                                      'worst_minute_s': 1621429800},
                                          'worst_holder': 0.957971,
                                          'delayed': 7,
                                          'worst_delay': 10800},
                        'closes_4h_trigger': {'censored': 0,
                                              'tbm': None,
                                              'summary': {'legs': 145,
                                                          'trigger_exits': 4,
                                                          'maturity_exits': 141,
                                                          'floor_legs': 0,
                                                          'below_floor_legs': 0,
                                                          'cap_legs': 0,
                                                          'worst_exit_ratio': 0.685594,
                                                          'worst_exit_entry_s': 1620849600,
                                                          'worst_exit_s': 1621440000,
                                                          'worst_ratio': 0.685594,
                                                          'worst_entry_s': 1620849600,
                                                          'worst_s': 1621440000,
                                                          'best_ratio': 1.223712},
                                              'worst_holder': None,
                                              'delayed': 0,
                                              'worst_delay': 0},
                        'closes_4h_maturity_only': {'censored': 0,
                                                    'tbm': None,
                                                    'summary': {'legs': 145,
                                                                'trigger_exits': 0,
                                                                'maturity_exits': 145,
                                                                'floor_legs': 0,
                                                                'below_floor_legs': 0,
                                                                'cap_legs': 0,
                                                                'worst_exit_ratio': 0.672659,
                                                                'worst_exit_entry_s': 1620835200,
                                                                'worst_exit_s': 1621440000,
                                                                'worst_ratio': 0.672659,
                                                                'worst_entry_s': 1620835200,
                                                                'worst_s': 1621440000,
                                                                'best_ratio': 1.223712},
                                                    'worst_holder': None,
                                                    'delayed': 0,
                                                    'worst_delay': 0}},
            '2022-05': {'sha': '5f7d9860a46f595adfc67a617e121d6adb68407903106a44bd5ada4fabfd9d7a',
                        'grid': 44701,
                        'samples': 44289,
                        'insuff': 0,
                        'contested_n': 412,
                        'contested': {'contested_minutes': 412,
                                      'outliers': {'A': 358,
                                                   'B': 4,
                                                   'D': 50},
                                      'usd_pair_within_tolerance': 358,
                                      'worst_spread_frac': 0.05725504328003228,
                                      'worst_spread_s': 1652340120},
                        'hours': 744,
                        'attested': 734,
                        'refused': 10,
                        'refused_ends': [1652259600,
                                         1652263200,
                                         1652277600,
                                         1652335200,
                                         1652338800,
                                         1652342400,
                                         1652346000,
                                         1652349600,
                                         1652353200,
                                         1652356800],
                        'stress': 0,
                        'breaker': 0,
                        'breaker_unknown': 3,
                        'gap_h': 8,
                        'max_hour_move': 0.07154,
                        'tie': {'compared': 187,
                                'divergences': 0,
                                'missing_minute': 0},
                        'worst_lag': 1.052963,
                        'trigger': {'censored': 0,
                                    'tbm': 0,
                                    'summary': {'legs': 566,
                                                'trigger_exits': 1,
                                                'maturity_exits': 565,
                                                'floor_legs': 0,
                                                'below_floor_legs': 0,
                                                'cap_legs': 0,
                                                'worst_exit_ratio': 0.699475,
                                                'worst_exit_entry_s': 1651726800,
                                                'worst_exit_s': 1652331600,
                                                'worst_ratio': 0.699475,
                                                'worst_entry_s': 1651726800,
                                                'worst_s': 1652331600,
                                                'best_ratio': 1.121118,
                                                'minute_floor_legs': 0,
                                                'worst_minute_ratio': 0.671604,
                                                'worst_minute_entry_s': 1651730400,
                                                'worst_minute_s': 1652334840},
                                    'worst_holder': 0.949701,
                                    'delayed': 10,
                                    'worst_delay': 25200},
                        'maturity_only': {'censored': 0,
                                          'tbm': 0,
                                          'summary': {'legs': 566,
                                                      'trigger_exits': 0,
                                                      'maturity_exits': 566,
                                                      'floor_legs': 0,
                                                      'below_floor_legs': 0,
                                                      'cap_legs': 0,
                                                      'worst_exit_ratio': 0.699475,
                                                      'worst_exit_entry_s': 1651726800,
                                                      'worst_exit_s': 1652331600,
                                                      'worst_ratio': 0.699475,
                                                      'worst_entry_s': 1651726800,
                                                      'worst_s': 1652331600,
                                                      'best_ratio': 1.121118,
                                                      'minute_floor_legs': 0,
                                                      'worst_minute_ratio': 0.671604,
                                                      'worst_minute_entry_s': 1651730400,
                                                      'worst_minute_s': 1652334840},
                                          'worst_holder': 0.949701,
                                          'delayed': 10,
                                          'worst_delay': 25200},
                        'closes_4h_trigger': {'censored': 0,
                                              'tbm': None,
                                              'summary': {'legs': 145,
                                                          'trigger_exits': 0,
                                                          'maturity_exits': 145,
                                                          'floor_legs': 0,
                                                          'below_floor_legs': 0,
                                                          'cap_legs': 0,
                                                          'worst_exit_ratio': 0.712155,
                                                          'worst_exit_entry_s': 1651737600,
                                                          'worst_exit_s': 1652342400,
                                                          'worst_ratio': 0.712155,
                                                          'worst_entry_s': 1651737600,
                                                          'worst_s': 1652342400,
                                                          'best_ratio': 1.111214},
                                              'worst_holder': None,
                                              'delayed': 0,
                                              'worst_delay': 0},
                        'closes_4h_maturity_only': {'censored': 0,
                                                    'tbm': None,
                                                    'summary': {'legs': 145,
                                                                'trigger_exits': 0,
                                                                'maturity_exits': 145,
                                                                'floor_legs': 0,
                                                                'below_floor_legs': 0,
                                                                'cap_legs': 0,
                                                                'worst_exit_ratio': 0.712155,
                                                                'worst_exit_entry_s': 1651737600,
                                                                'worst_exit_s': 1652342400,
                                                                'worst_ratio': 0.712155,
                                                                'worst_entry_s': 1651737600,
                                                                'worst_s': 1652342400,
                                                                'best_ratio': 1.111214},
                                                    'worst_holder': None,
                                                    'delayed': 0,
                                                    'worst_delay': 0}},
            '2022-06': {'sha': '6742fb074a00770e3b507ef34e5afda13797faa75f6017f2086c59fb68b4c58b',
                        'grid': 43261,
                        'samples': 43260,
                        'insuff': 0,
                        'contested_n': 1,
                        'contested': {'contested_minutes': 1,
                                      'outliers': {'B': 1},
                                      'usd_pair_within_tolerance': 0,
                                      'worst_spread_frac': 0.01472126313969735,
                                      'worst_spread_s': 1655794440},
                        'hours': 720,
                        'attested': 720,
                        'refused': 0,
                        'refused_ends': [],
                        'stress': 0,
                        'breaker': 0,
                        'breaker_unknown': 0,
                        'gap_h': 1,
                        'max_hour_move': 0.056636,
                        'tie': {'compared': 181,
                                'divergences': 0,
                                'missing_minute': 0},
                        'worst_lag': 1.042758,
                        'trigger': {'censored': 0,
                                    'tbm': 128,
                                    'summary': {'legs': 552,
                                                'trigger_exits': 129,
                                                'maturity_exits': 423,
                                                'floor_legs': 0,
                                                'below_floor_legs': 0,
                                                'cap_legs': 0,
                                                'worst_exit_ratio': 0.669756,
                                                'worst_exit_entry_s': 1654948800,
                                                'worst_exit_s': 1655539200,
                                                'worst_ratio': 0.669756,
                                                'worst_entry_s': 1654948800,
                                                'worst_s': 1655539200,
                                                'best_ratio': 1.209943,
                                                'minute_floor_legs': 0,
                                                'worst_minute_ratio': 0.663435,
                                                'worst_minute_entry_s': 1654948800,
                                                'worst_minute_s': 1655536980},
                                    'worst_holder': 0.973297,
                                    'delayed': 0,
                                    'worst_delay': 0},
                        'maturity_only': {'censored': 0,
                                          'tbm': 0,
                                          'summary': {'legs': 552,
                                                      'trigger_exits': 0,
                                                      'maturity_exits': 552,
                                                      'floor_legs': 0,
                                                      'below_floor_legs': 0,
                                                      'cap_legs': 0,
                                                      'worst_exit_ratio': 0.625099,
                                                      'worst_exit_entry_s': 1654981200,
                                                      'worst_exit_s': 1655586000,
                                                      'worst_ratio': 0.623132,
                                                      'worst_entry_s': 1654988400,
                                                      'worst_s': 1655586000,
                                                      'best_ratio': 1.209943,
                                                      'minute_floor_legs': 0,
                                                      'worst_minute_ratio': 0.616049,
                                                      'worst_minute_entry_s': 1654988400,
                                                      'worst_minute_s': 1655585580},
                                          'worst_holder': 0.958995,
                                          'delayed': 0,
                                          'worst_delay': 0},
                        'closes_4h_trigger': {'censored': 0,
                                              'tbm': None,
                                              'summary': {'legs': 139,
                                                          'trigger_exits': 27,
                                                          'maturity_exits': 112,
                                                          'floor_legs': 0,
                                                          'below_floor_legs': 0,
                                                          'cap_legs': 0,
                                                          'worst_exit_ratio': 0.670236,
                                                          'worst_exit_entry_s': 1654948800,
                                                          'worst_exit_s': 1655539200,
                                                          'worst_ratio': 0.670236,
                                                          'worst_entry_s': 1654948800,
                                                          'worst_s': 1655539200,
                                                          'best_ratio': 1.190425},
                                              'worst_holder': None,
                                              'delayed': 0,
                                              'worst_delay': 0},
                        'closes_4h_maturity_only': {'censored': 0,
                                                    'tbm': None,
                                                    'summary': {'legs': 139,
                                                                'trigger_exits': 0,
                                                                'maturity_exits': 139,
                                                                'floor_legs': 0,
                                                                'below_floor_legs': 0,
                                                                'cap_legs': 0,
                                                                'worst_exit_ratio': 0.631839,
                                                                'worst_exit_entry_s': 1654977600,
                                                                'worst_exit_s': 1655582400,
                                                                'worst_ratio': 0.631839,
                                                                'worst_entry_s': 1654977600,
                                                                'worst_s': 1655582400,
                                                                'best_ratio': 1.190425},
                                                    'worst_holder': None,
                                                    'delayed': 0,
                                                    'worst_delay': 0}},
            '2022-11': {'sha': '613683c0ed04a10f39d85117b776c307e277daa7cd35e445b76d96c670332a16',
                        'grid': 43261,
                        'samples': 43188,
                        'insuff': 0,
                        'contested_n': 73,
                        'contested': {'contested_minutes': 73,
                                      'outliers': {'A': 68, 'B': 3, 'D': 2},
                                      'usd_pair_within_tolerance': 68,
                                      'worst_spread_frac': 0.02600431300061601,
                                      'worst_spread_s': 1668082920},
                        'hours': 720,
                        'attested': 716,
                        'refused': 4,
                        'refused_ends': [1667937600,
                                         1668034800,
                                         1668085200,
                                         1668088800],
                        'stress': 0,
                        'breaker': 0,
                        'breaker_unknown': 3,
                        'gap_h': 3,
                        'max_hour_move': 0.05061,
                        'tie': {'compared': 181,
                                'divergences': 0,
                                'missing_minute': 0},
                        'worst_lag': 1.028885,
                        'trigger': {'censored': 0,
                                    'tbm': 0,
                                    'summary': {'legs': 548,
                                                'trigger_exits': 0,
                                                'maturity_exits': 548,
                                                'floor_legs': 0,
                                                'below_floor_legs': 0,
                                                'cap_legs': 0,
                                                'worst_exit_ratio': 0.76239,
                                                'worst_exit_entry_s': 1667800800,
                                                'worst_exit_s': 1668405600,
                                                'worst_ratio': 0.735197,
                                                'worst_entry_s': 1667624400,
                                                'worst_s': 1668038400,
                                                'best_ratio': 1.135283,
                                                'minute_floor_legs': 0,
                                                'worst_minute_ratio': 0.72807,
                                                'worst_minute_entry_s': 1667624400,
                                                'worst_minute_s': 1668035220},
                                    'worst_holder': 0.971926,
                                    'delayed': 4,
                                    'worst_delay': 7200},
                        'maturity_only': {'censored': 0,
                                          'tbm': 0,
                                          'summary': {'legs': 548,
                                                      'trigger_exits': 0,
                                                      'maturity_exits': 548,
                                                      'floor_legs': 0,
                                                      'below_floor_legs': 0,
                                                      'cap_legs': 0,
                                                      'worst_exit_ratio': 0.76239,
                                                      'worst_exit_entry_s': 1667800800,
                                                      'worst_exit_s': 1668405600,
                                                      'worst_ratio': 0.735197,
                                                      'worst_entry_s': 1667624400,
                                                      'worst_s': 1668038400,
                                                      'best_ratio': 1.135283,
                                                      'minute_floor_legs': 0,
                                                      'worst_minute_ratio': 0.72807,
                                                      'worst_minute_entry_s': 1667624400,
                                                      'worst_minute_s': 1668035220},
                                          'worst_holder': 0.971926,
                                          'delayed': 4,
                                          'worst_delay': 7200},
                        'closes_4h_trigger': {'censored': 0,
                                              'tbm': None,
                                              'summary': {'legs': 139,
                                                          'trigger_exits': 0,
                                                          'maturity_exits': 139,
                                                          'floor_legs': 0,
                                                          'below_floor_legs': 0,
                                                          'cap_legs': 0,
                                                          'worst_exit_ratio': 0.771728,
                                                          'worst_exit_entry_s': 1667793600,
                                                          'worst_exit_s': 1668398400,
                                                          'worst_ratio': 0.742509,
                                                          'worst_entry_s': 1667620800,
                                                          'worst_s': 1668038400,
                                                          'best_ratio': 1.105405},
                                              'worst_holder': None,
                                              'delayed': 0,
                                              'worst_delay': 0},
                        'closes_4h_maturity_only': {'censored': 0,
                                                    'tbm': None,
                                                    'summary': {'legs': 139,
                                                                'trigger_exits': 0,
                                                                'maturity_exits': 139,
                                                                'floor_legs': 0,
                                                                'below_floor_legs': 0,
                                                                'cap_legs': 0,
                                                                'worst_exit_ratio': 0.771728,
                                                                'worst_exit_entry_s': 1667793600,
                                                                'worst_exit_s': 1668398400,
                                                                'worst_ratio': 0.742509,
                                                                'worst_entry_s': 1667620800,
                                                                'worst_s': 1668038400,
                                                                'best_ratio': 1.105405},
                                                    'worst_holder': None,
                                                    'delayed': 0,
                                                    'worst_delay': 0}}}}

LEG_SETS = ("trigger", "maturity_only", "closes_4h_trigger",
            "closes_4h_maturity_only")


class PinnedCrashMonths(unittest.TestCase):
    def test_selection_ranking_is_computed_not_remembered(self):
        top = RUN["ranking"][:10]
        self.assertEqual([r["month"] for r in top],
                         [r["month"] for r in PINNED["ranking"]])
        for got, want in zip(top, PINNED["ranking"]):
            self.assertAlmostEqual(got["ratio"], want["ratio"], places=12)
            self.assertEqual(got["entry_s"], want["entry_s"])
            self.assertEqual(got["trough_s"], want["trough_s"])
        # The measured months are in the top eight; the partial and
        # boundary-crossing months named as owed rank above some.
        self.assertEqual(RUN["ranking"][0]["month"], "2020-03")

    def test_every_month_number_is_pinned(self):
        for label, want in PINNED["months"].items():
            m = RUN["months"][label]
            with self.subTest(month=label):
                self.assertEqual(m["manifest"]["sha256"], want["sha"])
                self.assertEqual(m["evidence"]["grid_minutes"], want["grid"])
                self.assertEqual(m["evidence"]["samples"], want["samples"])
                self.assertEqual(len(m["evidence"]["insufficient_close_s"]),
                                 want["insuff"])
                self.assertEqual(len(m["evidence"]["contested_close_s"]),
                                 want["contested_n"])
                self.assertEqual(m["contested"]["outliers"],
                                 want["contested"]["outliers"])
                self.assertEqual(
                    m["contested"]["usd_pair_within_tolerance"],
                    want["contested"]["usd_pair_within_tolerance"])
                self.assertAlmostEqual(m["contested"]["worst_spread_frac"],
                                       want["contested"]["worst_spread_frac"],
                                       places=12)
                self.assertEqual(len(m["hours"]), want["hours"])
                self.assertEqual(len(m["attested"]), want["attested"])
                self.assertEqual([h["end_s"] for h in m["refused"]],
                                 want["refused_ends"])
                self.assertEqual(m["stress_hours"], want["stress"])
                self.assertEqual(m["breaker_hours"], want["breaker"])
                self.assertEqual(m["breaker_unknown"],
                                 want["breaker_unknown"])
                self.assertEqual(m["longest_gap_h"], want["gap_h"])
                self.assertAlmostEqual(m["max_abs_hour_move"],
                                       want["max_hour_move"], places=6)
                self.assertEqual(m["source_a_vs_pinned_4h"], want["tie"])
                self.assertEqual(want["tie"]["divergences"], 0)
                self.assertAlmostEqual(m["worst_lag"][0], want["worst_lag"],
                                       places=6)
                for name in LEG_SETS:
                    got, pin = m[name], want[name]
                    self.assertEqual(got["censored"], pin["censored"])
                    if pin["tbm"] is not None:
                        self.assertEqual(got["trigger_before_maturity"],
                                         pin["tbm"])
                    for key, value in pin["summary"].items():
                        if isinstance(value, float):
                            self.assertAlmostEqual(got["summary"][key],
                                                   value, places=6,
                                                   msg=f"{name}.{key}")
                        else:
                            self.assertEqual(got["summary"][key], value,
                                             f"{name}.{key}")
                    self.assertEqual(
                        len([x for x in got["legs"]
                             if x["maturity_delay_s"]]), pin["delayed"])
                    self.assertEqual(
                        max([x["maturity_delay_s"] or 0
                             for x in got["legs"]]), pin["worst_delay"])
                    if pin["worst_holder"] is not None:
                        self.assertAlmostEqual(
                            min(x["holder_frac_at_exit_spot"]
                                for x in got["legs"]),
                            pin["worst_holder"], places=6)

    def test_stress_window_never_fired_in_these_months(self):
        # The finding, stated once so a rule change cannot bury it:
        # no attested hour of the four months moved anywhere near
        # the 20% stress line, and the breaker never fired either.
        for m in RUN["months"].values():
            self.assertEqual(m["stress_hours"], 0)
            self.assertEqual(m["breaker_hours"], 0)
            self.assertLess(m["max_abs_hour_move"], 0.10)


class ProvenanceGate(unittest.TestCase):
    def _copy(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        for name in ("PROVENANCE_TWAP_2022_11.json",
                     "btc_1m_closes_2022_11.csv"):
            shutil.copy(cm.DATA / name, tmp / name)
        return tmp

    def test_oversize_csv_refused_by_size_before_reading(self):
        tmp = self._copy()
        big = tmp / "btc_1m_closes_2022_11.csv"
        with open(big, "wb") as f:
            f.seek(cm.hb.MAX_SERIES_BYTES + 1)
            f.write(b"x")
        size = big.stat().st_size
        with self.assertRaisesRegex(ValueError, "refused by size"):
            cm.load_month("2022-11", tmp)
        self.assertEqual(big.stat().st_size, size)

    def test_oversize_manifest_refused_by_size(self):
        tmp = self._copy()
        big = tmp / "PROVENANCE_TWAP_2022_11.json"
        with open(big, "wb") as f:
            f.seek(cm.hb.MAX_MANIFEST_BYTES + 1)
            f.write(b"x")
        with self.assertRaisesRegex(ValueError, "refused by size"):
            cm.load_month("2022-11", tmp)

    def test_deeply_nested_manifest_refused_by_name(self):
        # Regression 2026-12-31: 16,000-deep nesting is inside the
        # size ceiling and escaped as a raw RecursionError.
        tmp = self._copy()
        (tmp / "PROVENANCE_TWAP_2022_11.json").write_text(
            "[" * 16000 + "]" * 16000)
        with self.assertRaisesRegex(ValueError, "nesting too deep"):
            cm.load_month("2022-11", tmp)

    def test_tampered_csv_is_refused(self):
        tmp = self._copy()
        path = tmp / "btc_1m_closes_2022_11.csv"
        raw = path.read_bytes()
        path.write_bytes(raw[:-2] + b"9\n")
        with self.assertRaisesRegex(ValueError, "sha256"):
            cm.load_month("2022-11", tmp)

    def test_wrong_month_and_stale_probe_are_refused(self):
        tmp = self._copy()
        path = tmp / "PROVENANCE_TWAP_2022_11.json"
        man = json.loads(path.read_text())
        man["month"] = "2022-10"
        path.write_text(json.dumps(man))
        with self.assertRaisesRegex(ValueError, "not 2022-11"):
            cm.load_month("2022-11", tmp)
        man["month"] = "2022-11"
        man["source_c_probe"][0]["rows_in_month"] = 1
        path.write_text(json.dumps(man))
        with self.assertRaisesRegex(ValueError, "stale"):
            cm.load_month("2022-11", tmp)

    def test_hostile_grid_refused_by_count(self):
        # Regression 2026-12-31: same grid materialisation as
        # twap_backtest.load_minutes -- step_s 1 over the pinned
        # month span built a ~2.7M-entry grid before the row
        # comparison; refused by count first.
        tmp = self._copy()
        path = tmp / "PROVENANCE_TWAP_2022_11.json"
        man = json.loads(path.read_text())
        man["step_s"] = 1
        path.write_text(json.dumps(man))
        with self.assertRaisesRegex(ValueError, "refused by count"):
            cm.load_month("2022-11", tmp)

    def test_missing_manifest_is_refused(self):
        with self.assertRaisesRegex(ValueError, "not evidence"):
            cm.load_month("2021-05", Path(tempfile.mkdtemp()))


if __name__ == "__main__":
    unittest.main()

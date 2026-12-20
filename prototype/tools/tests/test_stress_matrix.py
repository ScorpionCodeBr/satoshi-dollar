"""Testes unitários stdlib (unittest) para prototype/tools/stress_matrix.py."""
from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout

from prototype.tools.stress_matrix import (
    StressMatrixError,
    build_stress_matrix,
    main,
    render_markdown,
)


class TestStressMatrix(unittest.TestCase):
    def test_build_stress_matrix_classifica_solvente_liquidado_e_insolvente(self) -> None:
        m1 = build_stress_matrix("2", "100000", "100000", min_cr_bps=15_000)
        m2 = build_stress_matrix("2", "100000", "100000", min_cr_bps=15_000)
        self.assertEqual(m1["sha256"], m2["sha256"])

        by_shock = {s["shock_bps"]: s["status"] for s in m1["scenarios"]}
        self.assertEqual(by_shock[-1500], "SOLVENT")
        self.assertEqual(by_shock[-3000], "LIQUIDATED")
        self.assertEqual(by_shock[-5000], "LIQUIDATED")
        self.assertEqual(by_shock[-7000], "INSOLVENT")
        self.assertEqual(m1["summary"]["insolvent"], 1)

        md = render_markdown(m1)
        self.assertIn(m1["sha256"], md)
        self.assertIn("INSOLVENT", md)

    def test_recusa_floats_e_choques_invalidos(self) -> None:
        with self.assertRaises(StressMatrixError):
            build_stress_matrix(2.0, "100", "100")  # type: ignore[arg-type]
        with self.assertRaises(StressMatrixError):
            build_stress_matrix("2", "100", "100", shocks_bps=(-10_000,))
        with self.assertRaises(StressMatrixError):
            build_stress_matrix("2", "100", "100", min_cr_bps=5_000)

    def test_cli_json_e_erro(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--btc", "2", "--debt", "100000", "--price", "100000", "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["summary"]["total_scenarios"], 4)
        self.assertEqual(main(["--btc", "0"]), 2)


if __name__ == "__main__":
    unittest.main()

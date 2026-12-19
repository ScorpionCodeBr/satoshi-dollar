"""Testes unitários para prototype/tools/stress_matrix.py."""
from __future__ import annotations

import io
import json
from contextlib import redirect_stdout

import pytest

from prototype.tools.stress_matrix import (
    StressMatrixError,
    build_stress_matrix,
    main,
    render_markdown,
)


def test_build_stress_matrix_classifica_solvente_liquidado_e_insolvente():
    # 2 BTC @ 100k = 200k vs 100k debt => CR inicial 200%
    m1 = build_stress_matrix("2", "100000", "100000", min_cr_bps=15_000)
    m2 = build_stress_matrix("2", "100000", "100000", min_cr_bps=15_000)
    assert m1["sha256"] == m2["sha256"]

    by_shock = {s["shock_bps"]: s["status"] for s in m1["scenarios"]}
    assert by_shock[-1500] == "SOLVENT"     # CR 170%
    assert by_shock[-3000] == "LIQUIDATED"  # CR 140%
    assert by_shock[-5000] == "LIQUIDATED"  # CR 100%
    assert by_shock[-7000] == "INSOLVENT"   # CR 60%
    assert m1["summary"]["insolvent"] == 1

    md = render_markdown(m1)
    assert m1["sha256"] in md
    assert "INSOLVENT" in md


def test_recusa_floats_e_choques_invalidos():
    with pytest.raises(StressMatrixError):
        build_stress_matrix(2.0, "100", "100")
    with pytest.raises(StressMatrixError):
        build_stress_matrix("2", "100", "100", shocks_bps=(-10_000,))
    with pytest.raises(StressMatrixError):
        build_stress_matrix("2", "100", "100", min_cr_bps=5_000)


def test_cli_json_e_erro():
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(["--btc", "2", "--debt", "100000", "--price", "100000", "--format", "json"])
    assert rc == 0
    assert json.loads(buf.getvalue())["summary"]["total_scenarios"] == 4
    assert main(["--btc", "0"]) == 2

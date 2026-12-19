#!/usr/bin/env python3
"""Matriz determinística de stress de liquidação para o Satoshi Dollar (SATD).

Usa exclusivamente aritmética exata (``int`` / ``Fraction``) para simular
gaps súbitos no preço BTC/USD (ex.: ``-15%``, ``-30%``, ``-50%``, ``-70%``)
e medir:
- razão de colateralização após o choque (em basis points exatos);
- se o vault rompe a razão mínima de liquidação (``min_cr_bps``);
- se há déficit residual (insolvência após choque instantâneo).

Emite relatório reproduzível em JSON ou Markdown com ``SHA-256`` canônico.
Simulação puramente educacional/matemática — sem dinheiro real.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from fractions import Fraction
from typing import Any

BPS = 10_000
DEFAULT_SHOCKS_BPS = (-1500, -3000, -5000, -7000)


class StressMatrixError(ValueError):
    """Entrada inválida para a matriz de stress."""


def _require_int(val: Any, label: str, *, minimum: int = 0) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < minimum:
        raise StressMatrixError(f"{label} deve ser inteiro >= {minimum}, obtido {val!r}")
    return val


def _require_exact_positive(val: Any, label: str) -> Fraction:
    if isinstance(val, bool) or isinstance(val, float):
        raise StressMatrixError(f"{label} não aceita bool nem float: {val!r}")
    try:
        frac = Fraction(val)
    except (TypeError, ValueError, ZeroDivisionError) as exc:
        raise StressMatrixError(f"{label} inválido: {val!r}") from exc
    if frac <= 0:
        raise StressMatrixError(f"{label} deve ser positivo, obtido {val!r}")
    return frac


def _canonical_sha256(payload: dict[str, Any]) -> str:
    raw = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_stress_matrix(
    collateral_btc: int | Fraction | str,
    debt_usd: int | Fraction | str,
    btc_price_usd: int | Fraction | str,
    *,
    min_cr_bps: int = 15_000,
    shocks_bps: tuple[int, ...] = DEFAULT_SHOCKS_BPS,
) -> dict[str, Any]:
    """Calcula a matriz determinística de stress de liquidação em aritmética exata."""
    btc = _require_exact_positive(collateral_btc, "collateral_btc")
    debt = _require_exact_positive(debt_usd, "debt_usd")
    spot = _require_exact_positive(btc_price_usd, "btc_price_usd")
    min_cr = _require_int(min_cr_bps, "min_cr_bps", minimum=BPS)
    if not shocks_bps:
        raise StressMatrixError("shocks_bps não pode ser vazio")

    scenarios: list[dict[str, Any]] = []
    liquidated = 0
    insolvent = 0

    for shock in shocks_bps:
        if isinstance(shock, bool) or not isinstance(shock, int) or shock <= -BPS:
            raise StressMatrixError(f"choque inválido (deve ser > -{BPS} bps): {shock!r}")
        factor = Fraction(BPS + shock, BPS)
        shocked_price = spot * factor
        collateral_value = btc * shocked_price
        cr_bps = collateral_value * BPS / debt
        equity = collateral_value - debt

        if equity < 0:
            status = "INSOLVENT"
            insolvent += 1
            liquidated += 1
        elif cr_bps < min_cr:
            status = "LIQUIDATED"
            liquidated += 1
        else:
            status = "SOLVENT"

        scenarios.append({
            "shock_bps": shock,
            "shock_pct_display": f"{shock / 100:.2f}%",
            "shocked_btc_price_usd": f"{float(shocked_price):.2f}",
            "collateral_value_usd": f"{float(collateral_value):.2f}",
            "cr_bps_exact": f"{cr_bps.numerator}/{cr_bps.denominator}",
            "cr_pct_display": f"{float(cr_bps) / 100:.2f}%",
            "equity_usd": f"{float(equity):.2f}",
            "status": status,
        })

    core: dict[str, Any] = {
        "schema_version": 1,
        "parameters": {
            "collateral_btc": str(btc),
            "debt_usd": str(debt),
            "btc_price_usd": str(spot),
            "min_cr_bps": min_cr,
            "shocks_bps": list(shocks_bps),
        },
        "summary": {
            "total_scenarios": len(scenarios),
            "liquidated_or_worse": liquidated,
            "insolvent": insolvent,
        },
        "scenarios": scenarios,
    }
    return {**core, "sha256": _canonical_sha256(core)}


def render_markdown(matrix: dict[str, Any]) -> str:
    lines = [
        "# Matriz de Stress de Liquidação — SATD",
        "",
        f"- **Colateral:** `{matrix['parameters']['collateral_btc']} BTC`",
        f"- **Dívida:** `{matrix['parameters']['debt_usd']} USD`",
        f"- **Preço base BTC/USD:** `{matrix['parameters']['btc_price_usd']}`",
        f"- **Razão mínima (min CR):** `{matrix['parameters']['min_cr_bps'] / 100:.2f}%`",
        f"- **SHA-256 canônico:** `{matrix['sha256']}`",
        "",
        "| Choque | Preço BTC/USD | Valor Colateral | CR (%) | Patrimônio | Status |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    lines.extend(
        f"| {s['shock_pct_display']} | {s['shocked_btc_price_usd']} | "
        f"{s['collateral_value_usd']} | {s['cr_pct_display']} | "
        f"{s['equity_usd']} | `{s['status']}` |"
        for s in matrix["scenarios"]
    )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gera matriz determinística de stress de liquidação (SATD)."
    )
    parser.add_argument("--btc", default="2", help="Colateral em BTC (ex.: 2)")
    parser.add_argument("--debt", default="100000", help="Dívida em USD (ex.: 100000)")
    parser.add_argument("--price", default="100000", help="Preço spot BTC/USD")
    parser.add_argument("--min-cr-bps", type=int, default=15_000, help="CR mínimo em bps")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args(argv)
    try:
        matrix = build_stress_matrix(
            args.btc, args.debt, args.price, min_cr_bps=args.min_cr_bps
        )
    except StressMatrixError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(matrix, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        print(render_markdown(matrix))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

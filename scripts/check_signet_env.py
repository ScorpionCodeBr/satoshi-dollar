#!/usr/bin/env python3
"""WP1 environment check for the SATD Signet prototype (PHASE1_PLAN.md WP1).

Reports which prerequisites are present on this machine. It exits 0
always: the report is the result, not a pass/fail gate — a missing tool
is a finding ("WP1 cannot execute here yet"), not a crash. Standard
library only; no network calls, no keys, no funds.

Run:  python3 scripts/check_signet_env.py
"""
import shutil
import sys

REQUIRED_TOOLS = ("bitcoind", "bitcoin-cli", "cargo", "rustc")


def check_tool(name):
    """True when an executable called `name` is on PATH."""
    return shutil.which(name) is not None


def environment_report():
    """Presence of every WP1 prerequisite, plus the Python version."""
    return {
        "python_version": sys.version.split()[0],
        "tools": {name: check_tool(name) for name in REQUIRED_TOOLS},
        "missing": [n for n in REQUIRED_TOOLS if not check_tool(n)],
    }


def main():
    report = environment_report()
    print("SATD Signet environment (PHASE1_PLAN.md WP1)")
    print(f"  python3: {report['python_version']} (present)")
    for name, present in report["tools"].items():
        print(f"  {name}: "
              f"{'present' if present else 'MISSING — install before WP1'}")
    if report["missing"]:
        print(f"  WP1 cannot execute here yet: missing "
              f"{', '.join(report['missing'])}.")
        print("  See prototype/WP1_ENVIRONMENT.md for install steps.")
    else:
        print("  All WP1 tools present.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

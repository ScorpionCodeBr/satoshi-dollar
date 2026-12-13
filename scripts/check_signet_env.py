#!/usr/bin/env python3
"""WP1 environment check for the SATD Signet prototype (PHASE1_PLAN.md WP1).

Reports which prerequisites are present on this machine. It exits 0
always: the report is the result, not a pass/fail gate — a missing tool
is a finding ("WP1 cannot execute here yet"), not a crash. Standard
library only; no network calls, no keys, no funds.

Tools are searched on PATH first, then in the persistent toolchain
directory ~/workspace/.toolchain/bin. The persistent directory matters
because /usr/local/bin is ephemeral on this VM (wiped 2026-12-10: the
bitcoind/bitcoin-cli binaries and the cargo/rustc symlinks installed
there that morning were gone by midday, while the running bitcoind
process survived). Keep installs in the persistent directory; the
/usr/local/bin copies are a convenience for the current session only.

Run:  python3 scripts/check_signet_env.py
"""
import os
import shutil
import sys

REQUIRED_TOOLS = ("bitcoind", "bitcoin-cli", "cargo", "rustc")

# Persistent install locations (survive the /usr/local/bin wipe).
# The prior 2026-12-09/10 setup used ~/.local/bin + ~/workspace/tools/;
# this run added ~/workspace/.toolchain/bin.
PERSISTENT_BINS = tuple(os.path.expanduser(p) for p in (
    "~/.local/bin",
    "~/workspace/.toolchain/bin",
    "~/workspace/tools/bitcoin-core-32.1/bitcoin-32.1/bin",
))


def check_tool(name):
    """(present, where) — PATH first, then the persistent toolchain dirs."""
    found = shutil.which(name)
    if found is not None:
        return True, found
    for directory in PERSISTENT_BINS:
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return True, candidate
    return False, None


def environment_report():
    """Presence of every WP1 prerequisite, plus the Python version."""
    tools = {name: check_tool(name) for name in REQUIRED_TOOLS}
    return {
        "python_version": sys.version.split()[0],
        "tools": {name: present for name, (present, _) in tools.items()},
        "locations": {name: where for name, (_, where) in tools.items()},
        "missing": [n for n, (p, _) in tools.items() if not p],
    }


def main():
    report = environment_report()
    print("SATD Signet environment (PHASE1_PLAN.md WP1)")
    print(f"  python3: {report['python_version']} (present)")
    for name, present in report["tools"].items():
        where = report["locations"][name]
        print(f"  {name}: "
              f"{'present (' + where + ')' if present else 'MISSING — install before WP1'}")
    if report["missing"]:
        print(f"  WP1 cannot execute here yet: missing "
              f"{', '.join(report['missing'])}.")
        print("  See prototype/WP1_ENVIRONMENT.md for install steps.")
    else:
        print("  All WP1 tools present.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

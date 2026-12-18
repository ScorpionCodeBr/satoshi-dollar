#!/usr/bin/env python3
"""Back up and restore one guard's durable memory, pin-verified.

    python3 prototype/guard/guard_backup.py backup \
        --state guard-1.json --guard-id 1 --to guard-1.backup
    python3 prototype/guard/guard_backup.py restore \
        --from guard-1.backup --state guard-1.json --guard-id 1 \
        [--expect-head HEX] [--min-generation N]

A backup is built under the state lock from exactly the files the
manifest's per-file pins name, each hash judged as it is copied,
the descriptor written last and the directory renamed in whole:
a crash leaves staging, never a torn backup under the name an
operator would restore.  Restore verifies the backup whole before
the target is touched and swaps through a marker the next open
finishes, so an interrupted restore is the old state or the new
one.

Replay, exactly: where this disk's watermark stands, only the
backup that meets it -- same generation, same head -- restores.
Older would forget burned decisions and spent nonces; newer or
divergent may forget acts this history burned, and a head cannot
prove ancestry locally.  On a fresh disk no local evidence exists
and none is invented: ``--expect-head`` (a head pinned outside the
disk, printed by every backup and snapshot) and
``--min-generation`` are the witness the operator can bring, and
the report names which witness decided.  There is no force flag.  Measured 2026-12-18: the bare
``--expect-head`` cannot see a consistent rewrite that keeps
generation and head byte-identical (files, pins and manifest moved
together); the signed external head (``export_external_head``,
SPEED.md) covers the pin hashes too, so open a restored state with
that head pinned before trusting it.

Reports are one JSON object on stdout; a refusal is its named
reason on stderr and exit 2.  Test state only, like the guard
itself: no mainnet, no real funds, no operators.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import guard_policy  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    backup = commands.add_parser("backup", help="one consistent backup")
    backup.add_argument("--state", required=True)
    backup.add_argument("--guard-id", type=int, required=True)
    backup.add_argument("--to", required=True)
    restore = commands.add_parser("restore", help="restore, witnessed")
    restore.add_argument("--from", dest="source", required=True)
    restore.add_argument("--state", required=True)
    restore.add_argument("--guard-id", type=int, required=True)
    restore.add_argument("--expect-head")
    restore.add_argument("--min-generation", type=int)
    args = parser.parse_args(argv)
    try:
        if args.command == "backup":
            report = guard_policy.backup_guard_state(
                args.state, args.guard_id, args.to)
        else:
            report = guard_policy.restore_guard_state(
                args.source, args.state, args.guard_id,
                expect_head=args.expect_head,
                min_generation=args.min_generation)
    except guard_policy.GuardError as refusal:
        print(f"refused: {refusal}", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

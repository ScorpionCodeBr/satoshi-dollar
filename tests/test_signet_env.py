#!/usr/bin/env python3
"""Tests for scripts/check_signet_env.py (PHASE1_PLAN.md WP1 preparation).

Only the tool-detection logic is tested: `python3` is present on any
machine that runs this suite, and a nonsense name is absent on all of
them. No network calls, no keys, no funds.
"""
import io
import os
import shutil
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import check_signet_env  # noqa: E402


class TestSignetEnvCheck(unittest.TestCase):
    def test_python3_is_present(self):
        """The interpreter running the suite is, by definition, found."""
        present, where = check_signet_env.check_tool("python3")
        self.assertTrue(present)
        self.assertTrue(where)

    def test_nonsense_tool_is_absent(self):
        present, where = check_signet_env.check_tool(
            "definitely-not-a-real-tool-xyz")
        self.assertFalse(present)
        self.assertIsNone(where)

    def test_persistent_dir_is_a_fallback(self):
        """A tool present only in a persistent toolchain dir still
        counts — /usr/local/bin is ephemeral on this VM (wiped
        2026-12-10), so the check must not depend on it alone."""
        import tempfile
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmpdir:
            tool_name = "satd-persistent-only-bin"
            fake_bin = os.path.join(tmpdir, tool_name)
            with open(fake_bin, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\nexit 0\n")
            os.chmod(fake_bin, 0o755)
            with mock.patch.object(check_signet_env, "PERSISTENT_BINS", (tmpdir,)):
                present, where = check_signet_env.check_tool(tool_name)
            self.assertTrue(present)
            self.assertEqual(where, fake_bin)

    def test_report_lists_all_wp1_tools(self):
        """The report covers every WP1 prerequisite from PHASE1_PLAN.md
        section 3, and its `missing` list is exactly the absent ones."""
        report = check_signet_env.environment_report()
        for tool in ("bitcoind", "bitcoin-cli", "cargo", "rustc"):
            self.assertIn(tool, report["tools"])
            self.assertIsInstance(report["tools"][tool], bool)
        self.assertEqual(
            report["missing"],
            [t for t, p in report["tools"].items() if not p])
        self.assertTrue(report["python_version"])

    def test_main_prints_report_and_returns_zero(self):
        """main() prints one line per tool and returns 0 even when
        tools are missing — a missing tool is a finding, not a crash."""
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(check_signet_env.main(), 0)
        out = buf.getvalue()
        self.assertIn("SATD Signet environment", out)
        for tool in ("bitcoind", "bitcoin-cli", "cargo", "rustc"):
            self.assertIn(tool, out)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Tests for scripts/check_docs.py test-count enforcement.

Regression pinned here: the frost count in both READMEs once drifted
four tests behind the suite while check_docs still exited 0, because
frost was warning-only and the Portuguese table was never parsed.
Every Python suite in the component table is now a hard check in
both languages, and so is the Rust satd-vault count (counted from
#[test] attributes), which used to be reported unchecked. Link
checking likewise covers every repository markdown file, not only
the root docs and component READMEs.
"""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "check_docs", ROOT / "scripts" / "check_docs.py")
check_docs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_docs)


class CheckDocsCountTests(unittest.TestCase):
    def test_every_python_suite_is_a_hard_check(self):
        for target in ("prototype/frost", "prototype/cli",
                       "prototype/satd-oracle", "prototype/engine",
                       "prototype/keeper"):
            self.assertIn(target, check_docs.COUNT_CHECKS)
        self.assertFalse(hasattr(check_docs, "WARNING_ONLY"))

    def test_parse_claims_reads_english_and_portuguese(self):
        with tempfile.TemporaryDirectory() as tmp:
            en = Path(tmp) / "README.md"
            en.write_text(
                "| [prototype/frost](prototype/frost) | x (432 tests) |\n"
                "not a table row (999 tests)\n", encoding="utf-8")
            pt = Path(tmp) / "README.pt-BR.md"
            pt.write_text(
                "| [prototype/frost](prototype/frost) | x (432 testes) |\n",
                encoding="utf-8")
            self.assertEqual(check_docs.parse_claims(en),
                             {"prototype/frost": 432})
            self.assertEqual(check_docs.parse_claims(pt),
                             {"prototype/frost": 432})

    def test_stale_portuguese_count_is_a_failure(self):
        # Every target claims 1 in English; the Portuguese frost row
        # claims a stale 0. Loader counts are stubbed to 1 per suite
        # (3 for the whole tests/ directory: its three per-file rows).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, word in (("README.md", "tests"),
                               ("README.pt-BR.md", "testes")):
                rows = []
                for target in list(check_docs.COUNT_CHECKS) + list(
                        check_docs.RUST_COUNT_CHECKS):
                    claimed = 0 if (name.endswith("pt-BR.md")
                                    and target == "prototype/frost") else 1
                    rows.append(f"| [{target}]({target}) | x "
                                f"({claimed} {word}) |")
                (root / name).write_text("\n".join(rows) + "\n",
                                         encoding="utf-8")

            def fake_count(root_, test_dir, pattern):
                return (3 if pattern is None and test_dir == "tests"
                        else 1), []

            failures, warnings, notes = [], [], []
            with mock.patch.object(check_docs, "loader_count", fake_count), \
                    mock.patch.object(check_docs, "rust_test_count",
                                      lambda root_, src: (1, [])):
                check_docs.check_test_counts(root, failures, warnings, notes)
            self.assertEqual(warnings, [])
            self.assertEqual(len(failures), 1)
            self.assertIn("README.pt-BR.md claims 0 tests for "
                          "prototype/frost", failures[0])


    def test_rust_vault_is_a_hard_check(self):
        self.assertIn("prototype/satd-vault", check_docs.RUST_COUNT_CHECKS)

    def test_rust_test_count_counts_attributes_not_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src" / "nested"
            src.mkdir(parents=True)
            (src / "a.rs").write_text(
                "#[test]\nfn a() {}\n"
                "    #[tokio::test]\n    async fn b() {}\n"
                "// #[test] in a comment does not count\n"
                "#[cfg(test)]\nmod tests {}\n", encoding="utf-8")
            count, errors = check_docs.rust_test_count(Path(tmp), "src")
            self.assertEqual((count, errors), (2, []))
            count, errors = check_docs.rust_test_count(Path(tmp), "nope")
            self.assertEqual(count, 0)
            self.assertEqual(len(errors), 1)

    def test_stale_rust_count_is_a_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, word in (("README.md", "tests"),
                               ("README.pt-BR.md", "testes")):
                rows = [f"| [{t}]({t}) | x (1 {word}) |"
                        for t in check_docs.COUNT_CHECKS]
                rows.append("| [prototype/satd-vault](prototype/satd-vault)"
                            f" | x (81 {word}) |")
                (root / name).write_text("\n".join(rows) + "\n",
                                         encoding="utf-8")

            def fake_count(root_, test_dir, pattern):
                return (3 if pattern is None and test_dir == "tests"
                        else 1), []

            failures, warnings, notes = [], [], []
            with mock.patch.object(check_docs, "loader_count", fake_count), \
                    mock.patch.object(check_docs, "rust_test_count",
                                      lambda root_, src: (82, [])):
                check_docs.check_test_counts(root, failures, warnings, notes)
            self.assertEqual(len(failures), 2)
            self.assertTrue(all("claims 81 tests for prototype/satd-vault"
                                in f for f in failures))


class CheckDocsLinkCoverageTests(unittest.TestCase):
    def test_prototype_runbook_links_are_checked(self):
        # prototype/RUNBOOK.md and its sibling setup notes were never
        # link-checked: main() globbed only root *.md and
        # prototype/*/README.md.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "prototype").mkdir()
            (root / "prototype" / "RUNBOOK.md").write_text(
                "See [missing](NOPE.md) and [ok](../README.md).\n",
                encoding="utf-8")
            (root / "README.md").write_text("# x\n", encoding="utf-8")
            files = check_docs.find_markdown_files(root)
            self.assertIn(root / "prototype" / "RUNBOOK.md", files)
            failures = []
            checked = check_docs.check_links(root, files, failures)
            self.assertEqual(checked, 2)
            self.assertEqual(len(failures), 1)
            self.assertIn("prototype/RUNBOOK.md:1", failures[0])

    def test_caches_and_build_output_are_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (".pytest_cache/README.md",
                        "prototype/target/doc.md",
                        "prototype/__pycache__/x.md",
                        "prototype/RUNBOOK.md", "README.md"):
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("[broken](NOPE.md)\n", encoding="utf-8")
            files = check_docs.find_markdown_files(root)
            self.assertEqual(
                [str(f.relative_to(root)) for f in files],
                ["README.md", "prototype/RUNBOOK.md"])


if __name__ == "__main__":
    unittest.main()

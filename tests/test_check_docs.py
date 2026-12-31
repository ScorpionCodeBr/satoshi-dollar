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
                       "prototype/keeper", "prototype/judges"):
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
        # (and the number of per-file tests/ rows for full tests/ discovery).
        root_test_rows = sum(
            1 for d, p in check_docs.COUNT_CHECKS.values()
            if d == "tests" and p is not None
        )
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
                return (root_test_rows if pattern is None and test_dir == "tests"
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
        root_test_rows = sum(
            1 for d, p in check_docs.COUNT_CHECKS.values()
            if d == "tests" and p is not None
        )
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
                return (root_test_rows if pattern is None and test_dir == "tests"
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


class CheckDocsAudit20261217Tests(unittest.TestCase):
    def _root(self, tmp, files):
        root = Path(tmp)
        for rel, text in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return root

    def test_anchors_resolve_against_headings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp, {
                "README.md": "# Top\n[a](#top) [b](DOC.md#54-stress-twap) "
                             "[c](DOC.md#nope) [d](DOC.md#dup-1)\n",
                "DOC.md": "### 5.4 Stress TWAP\n## Dup\n## Dup\n"
                          "```\n## In Code\n```\n"})
            failures = []
            checked = check_docs.check_anchors(
                root, check_docs.find_markdown_files(root), failures)
            self.assertEqual(checked, 4)
            self.assertEqual(len(failures), 1)
            self.assertIn("#nope", failures[0])
            self.assertNotIn("in-code", check_docs.heading_anchors(
                root / "DOC.md"))

    def test_readme_table_parity_catches_a_vanished_row(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp, {
                "README.md": "| [a](a.md) | x |\n",
                "README.pt-BR.md": "| [a](a.md) | x |\n"
                                   "| [c](CHANGELOG.md) | x |\n"})
            failures, notes = [], []
            check_docs.check_readme_parity(root, failures, notes)
            self.assertEqual(len(failures), 1)
            self.assertIn("CHANGELOG.md", failures[0])

    def test_narrative_counts_banned_except_dated_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp, {
                "WHITEPAPER.md": "the full suite (119 tests).\n",
                "prototype/RUNBOOK.md": "run it  # 25 tests, all pass\n",
                "CHANGELOG.md": "then: (119 tests)\n",
                "README.md": "| [x](x) | (119 tests) |\n"})
            failures = []
            check_docs.check_narrative_counts(
                root, check_docs.find_markdown_files(root), failures)
            self.assertEqual(len(failures), 2)

    def test_contributing_must_name_every_suite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp, {"CONTRIBUTING.md": "tests only\n"})
            failures, notes = [], []
            check_docs.check_contributing(root, failures, notes)
            joined = " ".join(failures)
            for item in ("prototype/cli/tests", "prototype/satd-oracle/tests",
                         "cargo test", "scripts/check_docs.py"):
                self.assertIn(item, joined)

    def test_circuit_breaker_contradiction_cannot_return(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp, {
                "WHITEPAPER.md": "Redeem never pauses, except for a short "
                                 "automatic circuit breaker.\n"})
            failures = []
            check_docs.check_corrected_contradictions(
                root, check_docs.find_markdown_files(root), failures)
            self.assertTrue(any("circuit breaker" in f for f in failures))
            self.assertTrue(any("status coherence" in f for f in failures))


class CheckDocsInlineLinkTests(unittest.TestCase):
    def test_inline_link_targets_extracted(self):
        text = ("[a](b.md) ![alt](img.png) [c](<d e.md>) "
                "[f](g.md \"title\") two [h](i.md) [j](k.md)")
        self.assertEqual(
            [m.group(1) for m in check_docs.INLINE_LINK.finditer(text)],
            ["b.md", "img.png", "<d e.md>", "g.md", "i.md", "k.md"])

    def test_bracket_flood_is_not_a_link_and_stays_linear(self):
        # Regression 2026-12-31: '[' allowed inside link text made
        # finditer rescan the tail from every '[' start (128 KB of
        # brackets took 8.8 s, quadratic). No timing assertion --
        # completing inside the suite at this size is the bound.
        text = "[" * 64_000 + "a" * 64_000
        self.assertEqual(list(check_docs.INLINE_LINK.finditer(text)), [])
        text = "[abc" * 16_000 + "]"
        self.assertEqual(list(check_docs.INLINE_LINK.finditer(text)), [])

    def test_fence_blanking_matches_the_regex_specification(self):
        # blank_code is line-based for speed (see scripts/check_docs.py);
        # these outputs are the old FENCED_CODE regex's, pinned --
        # including the inline-code stage acting on stray backticks.
        cases = {
            "a\n```\nx\n```\nb\n": "a\n   \n \n   \nb\n",
            # Unclosed ``` stays a fence start that never matches; the
            # closed ~~~ pair inside still blanks (first two backticks
            # of the ``` line go to the inline-code stage).
            "```python\n~~~\ncode\n~~~\n": "  `python\n   \n    \n   \n",
            "~~~\n```\n~~~\n": "   \n   \n   \n",
            # Whitespace-only line after the close is absorbed (tab
            # becomes a space), the next content line is untouched.
            "```\nx\n```\n\t\nz\n": "   \n \n   \n \nz\n",
            # Four backticks never open/close a fence; the lines are
            # blanked by the inline-code stage instead, code stays.
            "````\ncode\n````\n": "    \ncode\n    \n",
            "```\nx\n```": "   \n \n   ",
        }
        for text, expected in cases.items():
            self.assertEqual(check_docs.blank_code(text), expected)

    def test_fence_flood_stays_linear(self):
        # Regression 2026-12-31: the FENCED_CODE regex rescanned the
        # tail from every unclosed fence start -- 8,000 "```python"
        # lines (80 KB) took 3.8 s, quadratic. No timing assertion --
        # completing inside the suite at this size is the bound.
        text = "```python\n" * 8_000
        # No fence ever closes, so the fence stage changes nothing;
        # the inline stage still blanks the first backtick pair of
        # each line, exactly as the regex version did.
        self.assertEqual(check_docs.blank_code(text),
                         "  `python\n" * 8_000)
        closed = "```\ncode\n```\n" * 4_000
        self.assertNotIn("code", check_docs.blank_code(closed))

    def test_many_links_keep_exact_line_numbers(self):
        # Regression 2026-12-31: extract_links counted newlines from
        # the top for every match -- 16,000 links took 1.28 s,
        # quadratic. Line numbers now come from one newline index.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "many.md"
            path.write_text(
                "".join(f"[l{i}](f{i}.md)\n" for i in range(16_000)),
                encoding="utf-8")
            links = check_docs.extract_links(path)
            self.assertEqual(len(links), 16_000)
            self.assertEqual(links[0], (1, "f0.md"))
            self.assertEqual(links[-1], (16_000, "f15999.md"))

    def test_reference_def_flood_without_closer_stays_linear(self):
        # Regression 2026-12-31: [^\]]+ in REFERENCE_DEF crossed
        # line breaks and rescanned the tail from every line start
        # -- 16,000 "[aaaa..." lines with no ']' anywhere (352 KB)
        # took 4.3 s, quadratic. No timing assertion -- completing
        # inside the suite at this size is the bound.
        text = "[aaaaaaaaaaaaaaaaaaaa\n" * 16_000
        self.assertEqual(list(check_docs.REFERENCE_DEF.finditer(text)), [])
        valid = "[lab]: <t u.md>\n[a]: b.md\n"
        self.assertEqual(
            [m.group(1) for m in check_docs.REFERENCE_DEF.finditer(valid)],
            ["<t u.md>", "b.md"])

    def test_slug_incomplete_link_flood_stays_linear(self):
        # Regression 2026-12-31: the slug link-strip regex rescanned
        # the tail from every '[' whose '(' never closed -- "[a](b "
        # x 16,000 (112 KB) took 1.1 s, quadratic. _strip_md_links
        # is the linear scan in scripts/check_docs.py; outputs below
        # are the old regex's, pinned case by case.
        self.assertEqual(
            check_docs._strip_md_links("[a](b " * 16_000), "[a](b " * 16_000)
        cases = {
            "[a](b.md)": "a",
            "[a [b](c)": "a [b",
            "[[b](c)": "[b",
            "[a] (b)": "[a] (b)",
            "[a](b [c](d)": "a",
            "[](x)": "",
            "[a](b) tail [c](d)": "a tail c",
            "[unclosed": "[unclosed",
            "[a](unclosed": "[a](unclosed",
        }
        for text, expected in cases.items():
            self.assertEqual(check_docs._strip_md_links(text), expected)
        self.assertEqual(check_docs.github_slug("5.4 Stress [TWAP](x.md)"),
                         "54-stress-twap")

    def test_loader_output_nesting_too_deep_is_a_named_error(self):
        # The loader's last stdout line is parsed with json.loads; a
        # line nested past the scanner's recursion limit used to crash
        # check_docs with a raw RecursionError (2026-12-31). It must
        # come back as a named loader failure, count 0.
        fake = mock.Mock(returncode=0, stderr="",
                         stdout="[" * 16000 + "]" * 16000)
        with mock.patch.object(check_docs.subprocess, "run",
                               return_value=fake):
            count, errors = check_docs.loader_count(
                ROOT, "tests", "test_check_docs.py")
        self.assertEqual(count, 0)
        self.assertEqual(errors,
                         ["loader output nesting too deep for tests"])

    def test_bracket_inside_link_text_is_a_stated_limit(self):
        # Balanced-bracket link text is not extracted (see the
        # INLINE_LINK comment in scripts/check_docs.py); a bracketed
        # inner link still yields its own target, as before.
        self.assertEqual(
            list(check_docs.INLINE_LINK.finditer("[a [b] c](d.md)")), [])
        self.assertEqual(
            [m.group(1) for m in check_docs.INLINE_LINK.finditer(
                "[a [b](c.md)")],
            ["c.md"])


if __name__ == "__main__":
    unittest.main()

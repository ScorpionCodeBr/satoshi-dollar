#!/usr/bin/env python3
"""Documentation consistency check for the SATD repository.

Verifies, using only the standard library and no network:

1. Every relative markdown link in every ``*.md`` file in the
   repository (hidden directories, ``target/``, and ``__pycache__/``
   excluded, so tool caches and build output do not count) resolves
   to an existing file or directory. This covers the prototype
   runbooks and setup notes, not only the root docs and component
   READMEs: those six files were previously never link-checked.
   External URLs, ``mailto:`` links, and pure ``#anchor`` links are
   skipped; ``#fragment``/``?query`` suffixes are stripped before the
   existence check. Links inside fenced code blocks and inline code
   spans are ignored, so examples in code do not count as links.
2. The test counts claimed in the README.md and README.pt-BR.md
   component tables match the actual ``unittest`` loader counts for
   every Python suite in the table (``tests/`` per file,
   ``prototype/engine/tests``, ``prototype/keeper/tests``,
   ``prototype/frost/tests``, ``prototype/cli/tests``, and
   ``prototype/satd-oracle/tests``). A stale count in either language
   is a failure, never a warning: the frost count once drifted four
   tests behind the suite while this check still exited 0. The Rust
   ``prototype/satd-vault`` count is checked the same way against the
   number of ``#[test]`` attributes under its ``src/`` (verified equal
   to ``cargo test -- --list`` when this check was added). Honest
   limit: attribute counting cannot see macro-generated, cfg-gated, or
   doc tests, so it can drift from cargo if the crate ever gains
   those; any other non-Python claim is reported as unchecked, not
   silently passed. Note that counting via
   the unittest loader imports the test modules, exactly as running
   the suites would; a module that fails to import is a failure here,
   not a count of one.
3. ``OPERATIONS.md``, ``SECURITY.md``, and ``CHANGELOG.md`` exist and
   each is linked from ``README.md`` or from one of the other two.

Exits 0 when everything checks out, 1 with one clear message per
failure otherwise. Warnings do not affect the exit code.

Run:  python3 scripts/check_docs.py [repo-root]
"""
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

# README component-table row (link target) -> (test directory, pattern).
# pattern=None means discover the whole directory. For the two root
# test files the per-file counts are checked, and their sum is also
# checked against a full discover of tests/.
COUNT_CHECKS = {
    "tests/test_simulate.py": ("tests", "test_simulate.py"),
    "tests/test_signet_env.py": ("tests", "test_signet_env.py"),
    "tests/test_check_docs.py": ("tests", "test_check_docs.py"),
    "prototype/engine": ("prototype/engine/tests", None),
    "prototype/keeper": ("prototype/keeper/tests", None),
    "prototype/frost": ("prototype/frost/tests", None),
    "prototype/cli": ("prototype/cli/tests", None),
    "prototype/satd-oracle": ("prototype/satd-oracle/tests", None),
}
# README component-table row (link target) -> Rust source directory
# whose #[test] attributes are counted.
RUST_COUNT_CHECKS = {
    "prototype/satd-vault": "prototype/satd-vault/src",
}
# Both language editions of the component table are checked; the
# Portuguese table claims counts as "(N testes)".
README_FILES = ("README.md", "README.pt-BR.md")
REQUIRED_LINKED_DOCS = ("OPERATIONS.md", "SECURITY.md", "CHANGELOG.md")

INLINE_LINK = re.compile(
    r"!?\[[^\]]*\]\(\s*(<[^>]+>|[^\s)]+)(?:\s+[\"'][^\"']*[\"'])?\s*\)")
REFERENCE_DEF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(<[^>]+>|\S+)", re.M)
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
FENCED_CODE = re.compile(r"^(```|~~~).*?^\1\s*$", re.M | re.S)
INLINE_CODE = re.compile(r"`[^`\n]*`")
TEST_COUNT_CLAIM = re.compile(r"\((\d+)\s+(?:tests?|testes?)\b")
RUST_TEST_ATTR = re.compile(r"^\s*#\[(?:[A-Za-z_]\w*::)*test(?:\([^)]*\))?\]")


def blank_code(text):
    """Replace code blocks/spans with spaces, preserving line numbers."""
    def blank(match):
        return re.sub(r"[^\n]", " ", match.group(0))
    return INLINE_CODE.sub(blank, FENCED_CODE.sub(blank, text))


def extract_links(path):
    """[(line_number, raw_target)] for inline and reference links."""
    text = blank_code(path.read_text(encoding="utf-8"))
    links = []
    for match in INLINE_LINK.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        links.append((line, match.group(1).strip("<>")))
    for match in REFERENCE_DEF.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        links.append((line, match.group(1).strip("<>")))
    return links


def is_relative(target):
    return not (SCHEME.match(target) or target.startswith(("//", "#")))


def find_markdown_files(root):
    """All repository *.md files, minus caches and build output."""
    files = []
    for path in sorted(root.rglob("*.md")):
        rel = path.relative_to(root)
        if any(part.startswith(".") or part in ("target", "__pycache__")
               for part in rel.parts[:-1]):
            continue
        files.append(path)
    return files


def check_links(root, md_files, failures):
    checked = 0
    for path in md_files:
        for line, target in extract_links(path):
            if not is_relative(target):
                continue
            rel = unquote(target.split("#", 1)[0].split("?", 1)[0])
            if not rel:
                continue
            checked += 1
            if not (path.parent / rel).exists():
                failures.append(
                    f"broken link: {path.relative_to(root)}:{line} "
                    f"-> {target} (no such file or directory)")
    return checked


# Each suite is counted in a fresh interpreter: test modules in
# different suites may share a module name, and importing them all
# into this process would collide in sys.modules.
_COUNT_SNIPPET = """
import json, sys, unittest
start, pattern = sys.argv[1], sys.argv[2] or None
loader = unittest.TestLoader()
if pattern:
    suite = loader.discover(start, pattern=pattern, top_level_dir=start)
else:
    suite = loader.discover(start, top_level_dir=start)
errors = []
def walk(node):
    for item in node:
        if isinstance(item, unittest.TestSuite):
            walk(item)
        elif type(item).__name__ == "_FailedTest":
            errors.append(str(item))
walk(suite)
print(json.dumps({"count": suite.countTestCases(), "errors": errors}))
"""


def loader_count(root, test_dir, pattern):
    """(count, [import errors]) via the unittest loader, isolated."""
    start = root / test_dir
    if not start.is_dir():
        return 0, [f"{test_dir} does not exist"]
    proc = subprocess.run(
        [sys.executable, "-c", _COUNT_SNIPPET, str(start), pattern or ""],
        capture_output=True, text=True, cwd=root)
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout).strip().splitlines()
        return 0, [f"loader crashed for {test_dir}: "
                   + (tail[-1] if tail else "no output")]
    result = json.loads(proc.stdout.strip().splitlines()[-1])
    return result["count"], result["errors"]


def rust_test_count(root, src_dir):
    """(count, [errors]) of #[test] attributes under a Rust src/ tree."""
    start = root / src_dir
    if not start.is_dir():
        return 0, [f"{src_dir} does not exist"]
    count = 0
    for path in sorted(start.rglob("*.rs")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if RUST_TEST_ATTR.match(line):
                count += 1
    return count, []


def parse_claims(path):
    """{link target: claimed count} from a README component table."""
    claims = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.lstrip().startswith("|"):
            continue
        count = TEST_COUNT_CLAIM.search(line)
        link = INLINE_LINK.search(line)
        if count and link:
            claims[link.group(1).strip("<>")] = int(count.group(1))
    return claims


def check_test_counts(root, failures, warnings, notes):
    claims_by_readme = {}
    for name in README_FILES:
        readme = root / name
        if not readme.exists():
            failures.append(f"{name} is missing; cannot check test counts")
            return
        claims_by_readme[name] = parse_claims(readme)

    root_claimed = 0
    for target, (test_dir, pattern) in COUNT_CHECKS.items():
        actual, errors = loader_count(root, test_dir, pattern)
        label = f"{test_dir}/{pattern}" if pattern else test_dir
        if errors:
            failures.append(
                f"test count: {label} failed to import: "
                + "; ".join(errors))
            if test_dir == "tests":
                root_claimed += claims_by_readme["README.md"].get(target, 0)
            continue
        for name in README_FILES:
            claims = claims_by_readme[name]
            if target not in claims:
                failures.append(
                    f"test count: {name} component table has no "
                    f"'(N tests)' claim for {target}")
                continue
            claimed = claims[target]
            if claimed != actual:
                failures.append(
                    f"test count: {name} claims {claimed} tests for "
                    f"{target}, unittest loader counts {actual} in {label}")
            else:
                notes.append(f"test count ok: {name} {target} = {actual}")
            if name == "README.md" and test_dir == "tests":
                root_claimed += claimed

    # The per-file claims must also add up to the whole tests/ suite,
    # so a new test file cannot slip in uncounted.
    actual, errors = loader_count(root, "tests", None)
    if errors:
        failures.append("test count: tests/ failed to import: "
                        + "; ".join(errors))
    elif root_claimed != actual:
        failures.append(
            f"test count: README.md claims {root_claimed} tests under "
            f"tests/ in total, unittest loader counts {actual}")
    else:
        notes.append(f"test count ok: tests/ total = {actual}")

    for target, src_dir in RUST_COUNT_CHECKS.items():
        actual, errors = rust_test_count(root, src_dir)
        if errors:
            failures.append(
                f"test count: {src_dir} could not be counted: "
                + "; ".join(errors))
            continue
        for name in README_FILES:
            claims = claims_by_readme[name]
            if target not in claims:
                failures.append(
                    f"test count: {name} component table has no "
                    f"'(N tests)' claim for {target}")
                continue
            claimed = claims[target]
            if claimed != actual:
                failures.append(
                    f"test count: {name} claims {claimed} tests for "
                    f"{target}, #[test] attributes count {actual} "
                    f"in {src_dir}")
            else:
                notes.append(f"test count ok: {name} {target} = {actual}")

    for name in README_FILES:
        for target, claimed in sorted(claims_by_readme[name].items()):
            if target not in COUNT_CHECKS and target not in RUST_COUNT_CHECKS:
                notes.append(
                    f"test count unchecked (not a Python unittest suite): "
                    f"{name} {target} claims {claimed} tests")


def check_required_docs(root, failures, notes):
    sources = [root / "README.md"] + [root / name
                                      for name in REQUIRED_LINKED_DOCS]
    linked_from = {}  # doc name -> set of source file names linking it
    for source in sources:
        if not source.exists():
            continue
        for _line, target in extract_links(source):
            if not is_relative(target):
                continue
            rel = unquote(target.split("#", 1)[0].split("?", 1)[0])
            resolved = (source.parent / rel).resolve()
            for name in REQUIRED_LINKED_DOCS:
                if resolved == (root / name).resolve():
                    linked_from.setdefault(name, set()).add(source.name)
    for name in REQUIRED_LINKED_DOCS:
        if not (root / name).exists():
            failures.append(f"required doc missing: {name}")
            continue
        # A doc linking to itself does not count.
        linkers = linked_from.get(name, set()) - {name}
        if not linkers:
            failures.append(
                f"required doc unlinked: {name} exists but is not "
                f"linked from README.md, OPERATIONS.md, SECURITY.md, "
                f"or CHANGELOG.md")
        else:
            notes.append(f"required doc ok: {name} linked from "
                         + ", ".join(sorted(linkers)))


def main(argv):
    root = (Path(argv[1]).resolve() if len(argv) > 1
            else Path(__file__).resolve().parent.parent)
    md_files = find_markdown_files(root)
    failures, warnings, notes = [], [], []

    links_checked = check_links(root, md_files, failures)
    check_test_counts(root, failures, warnings, notes)
    check_required_docs(root, failures, notes)

    for note in notes:
        print(f"ok: {note}")
    for warning in warnings:
        print(f"warning: {warning}")
    for failure in failures:
        print(f"FAIL: {failure}")
    print(f"checked {links_checked} relative links in "
          f"{len(md_files)} markdown files; "
          f"{len(failures)} failure(s), {len(warnings)} warning(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

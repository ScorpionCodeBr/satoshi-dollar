#!/usr/bin/env python3
"""Documentation consistency check for the SATD repository.

Verifies, using only the standard library and no network:

1. Every relative markdown link in every ``*.md`` file in the
   repository (hidden directories, ``target/``, and ``__pycache__/``
   excluded, so tool caches and build output do not count) resolves
   to an existing file or directory. This covers the prototype
   runbooks and setup notes, not only the root docs and component
   READMEs: those six files were previously never link-checked.
   External URLs and ``mailto:`` links are skipped;
   ``?query`` suffixes are stripped before the existence check and
   ``#fragment`` anchors are verified separately in (4). Links inside fenced code blocks and inline code
   spans are ignored, so examples in code do not count as links.
2. The test counts claimed in the README.md and README.pt-BR.md
   component tables match the actual ``unittest`` loader counts for
   every Python suite in the table (``tests/`` per file,
   ``prototype/engine/tests``, ``prototype/keeper/tests``,
   ``prototype/frost/tests``, ``prototype/cli/tests``, and
   ``prototype/satd-oracle/tests``, ``prototype/judges/tests``,
   ``prototype/backtest/tests``, ``prototype/coverage/tests``,
   ``prototype/funding/tests``, ``prototype/bridge/tests``).
   A stale count in either language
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
4. ``#fragment`` anchors (same-file and cross-file) resolve to a real
   heading, slugged the way GitHub slugs headings (duplicates get
   ``-1``, ``-2`` ...). Fragments used to be stripped unchecked.
5. English/Portuguese README table parity: the sequence of link
   targets in table rows is identical in both languages, so a row
   added to one edition cannot silently vanish from the other
   (``scripts/check_docs.py`` and ``CHANGELOG.md`` once did).
   Honest limit: structure only; prose inside a row can still drift.
6. Suite test counts have one source of truth, the README tables
   checked in (2). A parenthetical ``(N tests)`` / ``(N testes)`` or
   a ``# N tests`` command comment anywhere else is a failure, not
   (section-scoped counts like "13 tests in TestX" are not suite
   counts and are not trapped; they can still drift, a stated limit)
   a number to keep updating by hand. Exempt, by name, are dated
   historical records whose counts are what they observed then:
   ``CHANGELOG.md``, ``PHASE1_PLAN.md`` (work log), and
   ``ADVERSARIAL_REVIEW_2026-12-09.md``.
7. ``CONTRIBUTING.md`` names every test suite in (2), the Rust
   suite, and this script, so a suite cannot be omitted from the
   contributor instructions (``cli`` and ``satd-oracle`` once were).
8. Corrected contradictions do not come back: the circuit breaker
   pauses minting only, no satoshi dust is "swept" out of a UTXO,
   and the status headers of both READMEs, both whitepapers, and
   the spec point at the 2026-12-17 remediation record instead of
   claiming three different versions at once.

Not done here, deliberately: a single machine-readable parameter
source. The 2026-12-17 remediation is still changing parameters in
parallel fronts; freezing a registry now would canonize moving
numbers. The integrator should add it once the redesigns land, and
this script is where its check belongs.

Exits 0 when everything checks out, 1 with one clear message per
failure otherwise. Warnings do not affect the exit code.

Run:  python3 scripts/check_docs.py [repo-root]
"""
import bisect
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
    "tests/test_lean_bridge_properties.py": ("tests", "test_lean_bridge_properties.py"),
    "prototype/engine": ("prototype/engine/tests", None),
    "prototype/keeper": ("prototype/keeper/tests", None),
    "prototype/frost": ("prototype/frost/tests", None),
    "prototype/cli": ("prototype/cli/tests", None),
    "prototype/satd-oracle": ("prototype/satd-oracle/tests", None),
    "prototype/judges": ("prototype/judges/tests", None),
    "prototype/backtest": ("prototype/backtest/tests", None),
    "prototype/coverage": ("prototype/coverage/tests", None),
    "prototype/funding": ("prototype/funding/tests", None),
    "prototype/bridge": ("prototype/bridge/tests", None),
    "prototype/guard": ("prototype/guard/tests", None),
    "prototype/txformat": ("prototype/txformat/tests", None),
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

# Link text excludes '[' as well as ']'. Measured 2026-12-31: with
# '[' allowed, a hostile or broken markdown file made finditer rescan
# the tail from every '[' start -- 64,000 '[' + 64,000 'a' (128 KB,
# no link at all) took 8.8 s, growing quadratically. Excluding '['
# bounds each start's scan at the next '[' or ']', so the scan is
# linear. Stated limit: link text containing a literal '[' (balanced
# brackets) is not extracted; the whole repository corpus (72 files,
# 496 matches, raw and code-blanked) extracts identically either way,
# and the cases are pinned in tests/test_check_docs.py.
INLINE_LINK = re.compile(
    r"!?\[[^\[\]]*\]\(\s*(<[^>]+>|[^\s)]+)(?:\s+[\"'][^\"']*[\"'])?\s*\)")
# The label and the <...> target exclude '\n' as well as their
# closer. Measured 2026-12-31: with '\n' allowed, [^\]]+ crossed
# line breaks and rescanned the tail from every line start -- a
# file of 16,000 lines "[aaaa..." with no ']' anywhere (352 KB)
# took 4.3 s, growing quadratically. Bounded to one line the scan
# is linear. Stated limit: a reference label or <...> target that
# spans a line break is not extracted; the whole repository corpus
# extracts identically either way, proven in tests/test_check_docs.py.
REFERENCE_DEF = re.compile(r"^\s{0,3}\[[^\]\n]+\]:\s*(<[^>\n]+>|\S+)", re.M)
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
FENCED_CODE = re.compile(r"^(```|~~~).*?^\1\s*$", re.M | re.S)
# Line-based fence blanking (2026-12-31) replaces the FENCED_CODE scan
# in blank_code below. Measured: the regex rescanned the tail from
# every fence-start line whose marker never closed -- 8,000 lines of
# "```python" with no closing fence (80 KB) took 3.8 s, growing
# quadratically, and a contributed markdown file of ~1 MB would stall
# the check for minutes. The line scan precomputes the closing-line
# index of each marker once and is linear. FENCED_CODE stays as the
# executable specification: blank_code's output is byte-identical to
# the regex version on the whole repository corpus and on pinned
# constructed cases (tests/test_check_docs.py), including unclosed
# fences left untouched, mixed markers, and the whitespace-only lines
# the regex's trailing \s* absorbs after a closing fence.
_FENCE_CLOSE = {marker: re.compile("^" + marker + r"\s*$")
                for marker in ("```", "~~~")}
_WS_ONLY = re.compile(r"^\s*$")
INLINE_CODE = re.compile(r"`[^`\n]*`")
TEST_COUNT_CLAIM = re.compile(r"\((\d+)\s+(?:tests?|testes?)\b")
RUST_TEST_ATTR = re.compile(r"^\s*#\[(?:[A-Za-z_]\w*::)*test(?:\([^)]*\))?\]")


def _blank_fences(text):
    """FENCED_CODE.sub with spaces, in linear time (see note above)."""
    lines = text.split("\n")
    closes = {marker: [i for i, line in enumerate(lines)
                       if _FENCE_CLOSE[marker].match(line)]
              for marker in _FENCE_CLOSE}
    out = list(lines)
    i = 0
    while i < len(lines):
        marker = lines[i][:3]
        if marker not in closes:
            i += 1
            continue
        lst = closes[marker]
        k = bisect.bisect_right(lst, i)
        if k == len(lst):
            # Unclosed start: the regex advances and later lines may
            # still open their own fence, so only this line is passed.
            i += 1
            continue
        j = lst[k]
        for x in range(i, j + 1):
            out[x] = re.sub(r"[^\n]", " ", lines[x])
        j += 1
        # The regex's trailing \s* also absorbs whitespace-only lines
        # immediately after the closing fence into the match.
        while j < len(lines) and _WS_ONLY.match(lines[j]):
            out[j] = re.sub(r"[^\n]", " ", lines[j])
            j += 1
        i = j
    return "\n".join(out)


def blank_code(text):
    """Replace code blocks/spans with spaces, preserving line numbers."""
    def blank(match):
        return re.sub(r"[^\n]", " ", match.group(0))
    return INLINE_CODE.sub(blank, _blank_fences(text))


def extract_links(path):
    """[(line_number, raw_target)] for inline and reference links."""
    text = blank_code(path.read_text(encoding="utf-8"))
    # Line numbers from one precomputed newline index (2026-12-31):
    # counting "\n" from the top for every match was quadratic in the
    # number of links -- 16,000 links in 298 KB took 1.28 s, growing
    # x4 per doubling. Same (line, target) list either way, proven on
    # the whole corpus in tests/test_check_docs.py.
    newline_at = [m.start() for m in re.finditer("\n", text)]
    links = []
    for match in INLINE_LINK.finditer(text):
        line = bisect.bisect_right(newline_at, match.start()) + 1
        links.append((line, match.group(1).strip("<>")))
    for match in REFERENCE_DEF.finditer(text):
        line = bisect.bisect_right(newline_at, match.start()) + 1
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
    # RecursionError included (2026-12-31): a loader line nested deeper
    # than the JSON scanner's limit crashed this checker with a raw
    # traceback instead of a named loader failure. The snippet's own
    # output is flat, but its last line is whatever the loader printed
    # last -- refuse by name, like the crash branch above.
    try:
        result = json.loads(proc.stdout.strip().splitlines()[-1])
    except RecursionError:
        return 0, [f"loader output nesting too deep for {test_dir}"]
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


HISTORICAL_COUNT_DOCS = {"CHANGELOG.md", "PHASE1_PLAN.md",
                         "ADVERSARIAL_REVIEW_2026-12-09.md"}
STATUS_DOCS = ("README.md", "README.pt-BR.md", "WHITEPAPER.md",
               "WHITEPAPER.pt-BR.md", "DLC_ORACLE_SPEC.md")
BANNED_PHRASES = (
    "except during the automatic circuit breaker",
    "except for a short automatic circuit breaker",
    "exceto por um curto circuit breaker",
    "dust remainder stays in the vault",
    "1 sat dust\n  to the insurance fund",
    "Design v0.1 \u2014 not deployed",
    "Design v0.1 \u2014 n\u00e3o implantado",
    "Not implemented, not audited",
)
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$", re.M)
NARRATIVE_COUNT = re.compile(
    r"\(\d+\s+(?:tests?|testes?)\)|#\s+\d+\s+tests?\b")


def _strip_md_links(text):
    """re.sub(r"\\[([^\\]]*)\\]\\([^)]*\\)", r"\\1", text), in linear time.

    Measured 2026-12-31: the regex rescanned the tail from every
    '[' whose '(' group never closed -- "[a](b " repeated 16,000
    times (112 KB of heading text) took 1.1 s, growing
    quadratically. This scan never rescans a consumed region: a
    '[' whose first ']' is not followed by '(' cannot start a
    match at any '[' up to that ']' either (they all share the
    same first ']' and the same following character), so the
    whole span is skipped at once; a missing ']' or ')' ends the
    search, because every later match would need one too.
    Byte-identical to the regex on the whole repository corpus,
    on pinned constructed cases and on randomized fuzz inputs
    (tests/test_check_docs.py).
    """
    out, i, n = [], 0, len(text)
    while i < n:
        j = text.find("[", i)
        if j == -1:
            out.append(text[i:])
            break
        k = text.find("]", j + 1)
        if k == -1:
            out.append(text[i:])
            break
        if k + 1 < n and text[k + 1] == "(":
            m = text.find(")", k + 2)
            if m == -1:
                out.append(text[i:])
                break
            out.append(text[i:j])
            out.append(text[j + 1:k])
            i = m + 1
            continue
        out.append(text[i:k + 1])
        i = k + 1
    return "".join(out)


def github_slug(heading):
    """GitHub heading anchor: lowercase, drop punctuation, spaces to -."""
    text = _strip_md_links(heading)
    text = text.replace("`", "").strip().lower()
    text = re.sub(r"[^\w\- ]", "", text, flags=re.UNICODE)
    return text.replace(" ", "-")


def heading_anchors(path):
    anchors, seen = set(), {}
    text = blank_code(path.read_text(encoding="utf-8"))
    for match in HEADING.finditer(text):
        slug = github_slug(match.group(2))
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        anchors.add(slug if count == 0 else f"{slug}-{count}")
    return anchors


def check_anchors(root, md_files, failures):
    cache = {}
    checked = 0
    for path in md_files:
        for line, target in extract_links(path):
            if SCHEME.match(target) or target.startswith("//"):
                continue
            if "#" not in target:
                continue
            rel, fragment = target.split("#", 1)
            fragment = unquote(fragment.split("?", 1)[0])
            if not fragment:
                continue
            dest = (path.parent / unquote(rel)) if rel else path
            if not dest.is_file() or dest.suffix != ".md":
                continue  # existence is check_links' failure to report
            checked += 1
            cache.setdefault(dest.resolve(), heading_anchors(dest))
            if fragment not in cache[dest.resolve()]:
                failures.append(
                    f"broken anchor: {path.relative_to(root)}:{line} "
                    f"-> {target} (no such heading)")
    return checked


def table_link_targets(path):
    targets = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("|"):
            match = INLINE_LINK.search(line)
            if match:
                targets.append(match.group(1).strip("<>"))
    return targets


def check_readme_parity(root, failures, notes):
    en, pt = root / "README.md", root / "README.pt-BR.md"
    if not (en.exists() and pt.exists()):
        return
    a, b = table_link_targets(en), table_link_targets(pt)
    if a != b:
        failures.append(
            "README table parity: link targets differ; only in "
            f"README.md {sorted(set(a) - set(b))}, only in "
            f"README.pt-BR.md {sorted(set(b) - set(a))}"
            + ("" if set(a) != set(b) else " (same rows, different order)"))
    else:
        notes.append(f"README table parity ok: {len(a)} linked rows")


def check_narrative_counts(root, md_files, failures):
    for path in md_files:
        rel = str(path.relative_to(root))
        if rel in README_FILES or rel in HISTORICAL_COUNT_DOCS:
            continue
        for number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), 1):
            if NARRATIVE_COUNT.search(line):
                failures.append(
                    f"narrative test count: {rel}:{number} restates a "
                    "suite count outside the README tables (the single "
                    f"source): {line.strip()[:100]}")


def check_contributing(root, failures, notes):
    path = root / "CONTRIBUTING.md"
    if not path.exists():
        failures.append("CONTRIBUTING.md is missing")
        return
    text = path.read_text(encoding="utf-8")
    needed = sorted({d for d, _ in COUNT_CHECKS.values()})
    needed += ["cargo test", "scripts/check_docs.py"]
    for item in needed:
        if item not in text:
            failures.append(
                f"CONTRIBUTING.md omits {item!r} from the test suites")
    notes.append("CONTRIBUTING suites checked: " + ", ".join(needed))


def check_corrected_contradictions(root, md_files, failures):
    for path in md_files:
        rel = str(path.relative_to(root))
        if rel in HISTORICAL_COUNT_DOCS:
            continue
        text = path.read_text(encoding="utf-8")
        for phrase in BANNED_PHRASES:
            if phrase in text:
                failures.append(
                    f"corrected contradiction is back: {rel} contains "
                    f"{phrase!r}")
    for name in STATUS_DOCS:
        path = root / name
        if path.exists() and "AUDIT_REMEDIATION_2026-12-17.md" not in \
                path.read_text(encoding="utf-8"):
            failures.append(
                f"status coherence: {name} does not point at "
                "AUDIT_REMEDIATION_2026-12-17.md")


def main(argv):
    root = (Path(argv[1]).resolve() if len(argv) > 1
            else Path(__file__).resolve().parent.parent)
    md_files = find_markdown_files(root)
    failures, warnings, notes = [], [], []

    links_checked = check_links(root, md_files, failures)
    check_test_counts(root, failures, warnings, notes)
    check_required_docs(root, failures, notes)
    anchors_checked = check_anchors(root, md_files, failures)
    check_readme_parity(root, failures, notes)
    check_narrative_counts(root, md_files, failures)
    check_contributing(root, failures, notes)
    check_corrected_contradictions(root, md_files, failures)

    for note in notes:
        print(f"ok: {note}")
    for warning in warnings:
        print(f"warning: {warning}")
    for failure in failures:
        print(f"FAIL: {failure}")
    print(f"checked {links_checked} relative links and "
          f"{anchors_checked} anchors in {len(md_files)} markdown files; "
          f"{len(failures)} failure(s), {len(warnings)} warning(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

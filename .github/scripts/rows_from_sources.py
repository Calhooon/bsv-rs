#!/usr/bin/env python3
"""Each test binary's row (`tests/rows/<stem>.md`, one line) held to its source (#706).

The rows live one a file: `tests/rows/<stem>.md`
holds the binary's table row and nothing else, so two changes that each add or rewrite a row
touch two files (`tests/CLAUDE.md`, "Files"). This script reads the folder, checks
its form and writes two cells of a row from the binary's source.

A row names, in its Modules cell, at least the modules its file's source names
(`affected_tests.used_modules` over the binary and the module files it declares: a
`bsv_rs::<m>` path, a crate-root re-export named through the crate), so the nightly's
direct reading (#685) reaches the binary for its modules' mutants. A binary that reaches
a module only through a caller (it names `bsv_rs::transaction`, and the transaction code
calls `crate::script`) gains that module where its row's description already says it
exercises it (`CALLER_WORDS`); otherwise the row is left to the convention, and the
writer counts what it left.

The caller clause is a judgment: the words above applied it once, and the pairs it decided
are frozen in `tests/caller_modules_706.txt` (`FROZEN`), which `--check` and the guard both
read, so no edit drops one with CI green (#708 fold).

A row shared by several files (the #537 and #544 rows) carries one part per file in its
Modules cell (`` `a.rs`: `m`, `n`; `b.rs`: none ``), each from that file's own source: the
row's union is no file's reading (#708 fold, the cold read's: the union put all twelve
binaries in modules their sources never name).

A row's Tests cell opens with the count of its binary's tests that run, where the source
says it (`test_count`): the writer sets that integer and keeps the words after it, so a
count is never edited by hand.

Without `--check` the script writes the cells and keeps every module a cell already names
for the file (a shared row's union cell is not kept: it is no file's); it never writes a
description, so a binary without a row is printed, not added. With `--check` it writes
nothing and refuses the folder's form (`form_refusals`), a binary without a row, a stem
named in two rows (#712), a row naming fewer modules than its source, a shared row without
a part per file, a row dropping a frozen module and a Tests cell the writer would move.
Its own tests run `--check` on the tree each week. `--table` prints the rows as one table.

On a tree `--check` passes the writer is the identity, byte for byte (since
2026-11-12): it rewrites only a cell that moves (`with_cell`), a `|` inside a code span or
escaped is text to the reader (`affected_tests.cell_spans`), and a row file is read and
written as UTF-8 bytes; `test_rows_from_sources.py` holds it.

The tests that are no Rust binary, the Python test files (`test_*.py`, anywhere in the tree),
have their rows too, one file a test file (#1330): `tests/script_rows/<stem>.md`, one
paragraph on one line that opens with the test file's path, a row of several files naming
each in its subject (the words before its first `: `, a bare name read in the opening file's
folder). `--check` holds the test files EQUAL to the files the rows name
(`script_row_refusals`): a test file no row names, a row naming no test file, a file named by
two rows, two test files of one stem (a row is found by its stem), a row file not named by its
opening file's stem, and the tests' guide naming a script test other than `NAMED_IN_GUIDE`'s
(or no longer naming one of them) are each refused, so a test's description never grows the
guide again. The guide's check is one of tokens: it refuses a script test's file name or stem
as a whole word anywhere in the guide (a code span, a path, plain prose); prose that names no
test is not refused, and since the
rows are held equal to the tests, a test loses nothing by having no paragraph there.
"""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

# The modules beside this file are found in its own folder, searched ahead of every other,
# also under `python3 -I`, which leaves a script's folder off the import path. That folder is
# trusted: it is the checkout this script was fetched in and run from, never a tree it is
# pointed at to read or measure.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import affected_tests as affected  # noqa: E402
import cli_paths  # noqa: E402

# Never named in a row: a change to `src/error*` reaches every target already
# (`affected_tests.EVERYTHING`), and `util` is crate-private.
UNNAMED = {"error", "util"}
# The modules the nightly measures, and the words of a row's description that say a
# binary reaching the module only through a caller exercises it (#706, item 3).
CALLER_WORDS = {
    "script": re.compile(
        r"\b(?:locking|unlocking) scripts?\b|\binterpreter\b|`Spend`|\bOP_[A-Z0-9]+|[Ss]ighash"
        r"|PushDrop|\bP2PKH\b|\bP2PK\b|CHECKSIG|scriptCode|`(?:Locking|Unlocking)?Script`"
        r"|\bscripts? (?:execut|verif|evaluat|run)|\bscript templates?\b|\bscripts\b|\bspends?\b"
        r"|\bspent\b|ANYONECANPAY|\bsigned family\b"),
    "transaction": re.compile(
        r"\bBEEF\b|`Beef`|MerklePath|\b[Mm]erkle path|`Transaction`|\btransactions?\b"
        r"|\bBUMP\b|\bbroadcasters?\b|\bSPV\b|ChainTracker|\bchain tracker"),
    "wallet": re.compile(
        r"\bwallet\b|ProtoWallet|WalletClient|WalletInterface|KeyDeriver|\bBRC-100\b"
        r"|create_action|createAction|\bsubstrate"),
}
# The caller clause's pairs, frozen (#708 fold): `<stem> <module>` per line, `#` a comment.
FROZEN = Path("tests") / "caller_modules_706.txt"
SENTENCE = ("a row names, in its Modules cell, at least the modules its file's source names "
            "by a `bsv_rs::` path or a crate-root re-export (tests/CLAUDE.md, ## Files)")
# The rows' folder: one file a row (`nightly_mutants.ROWS_DIR`).
ROWS = affected.nightly.ROWS_DIR
# The rows of the tests that are no Rust binary (#1330): one file a test file, named by its
# stem, its one line a paragraph opening with the file's path.
SCRIPT_ROWS = "tests/script_rows"
# A test file that is no Rust binary: a Python test module, by unittest's default pattern.
SCRIPT_TEST = re.compile(r"test_[A-Za-z0-9_]*\.py")
# What the tests' guide names as a script test: a file name of that pattern (a glob of one
# too, `test_proof_*.py`), or a whole word that is a script test's stem, in a code span, a
# path or plain prose alike.
GUIDE_SCRIPT_NAME = re.compile(r"(?<![\w*])test_[\w*]*\.py\b")
GUIDE_SCRIPT_STEM = re.compile(r"\btest_\w+")
# The script tests the tests' guide names in passing, each with its reason; any other it names
# is refused (its words belong in its row), and an entry the guide no longer names is refused.
NAMED_IN_GUIDE = {
    "test_rows_from_sources.py": "the writer's own tests, named in the guide's paragraph on "
                                 "the writer (`## Files`, \"A row's modules\")",
}


# The Tests cell (the second): a binary's tests counted from its sources, since the rows
# live in `tests/rows/`. A `#[test]` or `#[tokio::test]` attribute outside comments and
# literals is one test, less the ones under `#[ignore]`.
TESTS_CELL = 2
TEST_ATTRIBUTE = re.compile(r"#\[\s*(?:tokio\s*::\s*)?test\s*(?:\([^\]]*\))?\s*\]")
ATTRIBUTE_RUN = re.compile(r"(?:\s*#\[[^\]]*\])*")
MACRO = re.compile(r"\bmacro_rules\s*!\s*\w+\s*([({\[])")
INCLUDE = re.compile(r"\binclude\s*!")
CLOSING = {"(": ")", "{": "}", "[": "]"}


# Folders the walk passes over: build output, the VCS, dependencies.
SKIP_DIRS = {".git", "target", "node_modules", "artifacts"}


def walk(root):
    """Every file of the tree under `root`, relative, in sorted order: in a git checkout the
    files git holds or would add (`--cached --others --exclude-standard`, so build output and
    other ignored files are no part of it, and another repository checked out inside the tree
    is listed as its folder alone; a host's own ignore file is not read), else every file but
    the skipped folders', the hidden ones but `.github` and a folder holding its own `.git`
    entry (another checkout put inside the tree)."""
    # A host's own ignore file is not read, so every host lists one set.
    listed = subprocess.run(["git", "-C", str(root), "-c", "core.excludesFile=" + os.devnull,
                             "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                            capture_output=True)
    top = subprocess.run(["git", "-C", str(root), "rev-parse", "--show-toplevel"],
                         capture_output=True, text=True)
    if listed.returncode == 0 and top.returncode == 0 \
            and Path(top.stdout.strip()).resolve() == Path(root).resolve():
        names = sorted({n for n in listed.stdout.decode().split("\0") if n})
        return [Path(n) for n in names if (Path(root) / n).is_file()]
    out = []
    for here, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and (d == ".github" or not d.startswith("."))
                         and not os.path.lexists(os.path.join(here, d, ".git")))
        rel = Path(here).relative_to(root)
        out.extend(rel / f for f in sorted(files))
    return out


def code(text):
    """Rust source less its comments, with every string and character literal emptied
    (`affected.TOKEN`): an attribute written inside a fixture's text is no attribute."""
    return affected.TOKEN.sub(lambda m: "" if m.group(0).startswith("/") else '""', text)


def without_macros(text):
    """`text` less the body of every `macro_rules!` definition, and whether one of them
    holds a test attribute (written once there, a test at each expansion)."""
    out, at, emits = [], 0, False
    for match in MACRO.finditer(text):
        if match.start() < at:
            continue
        opening, depth, end = match.group(1), 1, match.end()
        while end < len(text) and depth:
            depth += (text[end] == opening) - (text[end] == CLOSING[opening])
            end += 1
        emits = emits or bool(TEST_ATTRIBUTE.search(text, match.end(), end))
        out.append(text[at:match.start()])
        at = end
    return "".join(out) + text[at:], emits


PATH_ATTRIBUTE = re.compile(r'#\[path\s*=\s*"([^"]+)"\]')
DECLARATION = re.compile(
    r"(?:#\[path = <([^>]+)>\]\s*)?(?:pub(?:\([^)]*\))?\s+)?mod\s+([a-z0-9_]+)\s*;")


def declared_sources(root, file):
    """`file` and every module file its code declares, transitively: `affected.module_sources`
    read over the code alone (`code`), so a `mod x;` written in a fixture's text declares
    nothing. (The modules' reading keeps the wider walk: a module too many names no test.)"""
    seen, todo = [], [Path(file)]
    while todo:
        path = todo.pop()
        if path in seen or not (root / path).is_file():
            continue
        seen.append(path)
        text = code(PATH_ATTRIBUTE.sub(r"#[path = <\1>]", (root / path).read_text(errors="replace")))
        is_root = path.parent == Path("tests") and path.suffix == ".rs"
        home = path.parent if is_root or path.name == "mod.rs" else path.with_suffix("")
        for attribute, name in DECLARATION.findall(text):
            if attribute:
                todo.append(Path(os.path.normpath(path.parent / attribute)))
            else:
                todo += [home / f"{name}.rs", home / name / "mod.rs"]
    return seen


def test_count(root, stem):
    """The tests of the binary `tests/<stem>.rs` with the module files it declares, counted
    from the source: `(run, ignored)`, or None where the source does not say: an `include!`,
    a `macro_rules!` whose body holds a test attribute (the count is its expansions'), a test
    under a `cfg` of the target (the count is the host's)."""
    run = ignored = 0
    for source in declared_sources(root, f"tests/{stem}.rs"):
        text, emits = without_macros(code((root / source).read_text(errors="replace")))
        if emits or INCLUDE.search(text):
            return None
        for match in TEST_ATTRIBUTE.finditer(text):
            before = re.search(r"(?:#\[[^\]]*\]\s*)*$", text[max(0, match.start() - 600):match.start()])
            around = before.group(0) + ATTRIBUTE_RUN.match(text, match.end()).group(0)
            if re.search(r"#\[\s*cfg\b[^\]]*\btarget_", around):
                return None
            if re.search(r"#\[\s*ignore\b", around):
                ignored += 1
            else:
                run += 1
    return run, ignored


def counted_cell(cell, count):
    """A Tests cell with its opening integer set to `count`'s tests that run; the words
    after it (the ignored ones, a feature's share) are the author's and kept. None where the
    cell opens with no integer or the count is not read (`test_count`)."""
    opening = re.match(r"\d+", cell)
    if count is None or opening is None:
        return None
    return str(count[0]) + cell[opening.end():]


def frozen(root):
    """`FROZEN`'s pairs: each stem to the modules its row must keep."""
    pairs = {}
    path = root / FROZEN
    for line in (path.read_text().splitlines() if path.is_file() else []):
        words = line.split("#", 1)[0].split()
        if words:
            stem, module = words
            pairs.setdefault(stem, set()).add(module)
    return pairs


def files_section(lines):
    """The index range of the `## Files` section's lines."""
    start = next(i for i, line in enumerate(lines) if line.strip() == "## Files")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    return start, end


def row_files(row):
    """The `.rs` names of a row's File cell."""
    return re.findall(r"`([^`]+)\.rs`", affected.row_cells(row)[0])


class Reading:
    """The tree's sources read once: each test file's modules by its own source."""

    def __init__(self, root):
        self.root = root
        self.tree = affected.Tree(root)
        self.named = self.tree.modules - UNNAMED
        self.callers = {m: self.tree.callers(m) for m in CALLER_WORDS}

    def source(self, name):
        """The modules a file's source names: a binary with its module files, else the file."""
        stem = Path(name).stem
        if "/" not in name and stem in self.tree.texts:
            text = self.tree.texts[stem]
        else:
            text = "\n".join((self.root / s).read_text(errors="replace")
                             for s in affected.module_sources(self.root, f"tests/{name}.rs"))
        return affected.used_modules(text, self.tree.modules, self.tree.exported) & self.named

    def through_callers(self, name, description):
        """The measured modules the file reaches only through a caller, its row's
        description saying it exercises them."""
        own = self.source(name)
        return {m for m, words in CALLER_WORDS.items()
                if m not in own and own & self.callers[m] and words.search(description)}


def cell(modules):
    return ", ".join(f"`{m}`" for m in sorted(modules)) or "none"


def shared(parts):
    """A shared row's Modules cell, one part per file in the File cell's order."""
    return "; ".join(f"`{name}.rs`: {cell(modules)}" for name, modules in parts)


def join_row(cells):
    """A row written from its cells: the reader's inverse (`read_row(join_row(c)) == c` for
    cells whose every `|` is escaped or in a code span and with no edge white space)."""
    return "| " + " | ".join(cells) + " |"


def read_row(row):
    """A row's cells as the writer reads them (`affected.row_cells`)."""
    return affected.row_cells(row)


def with_cell(row, index, text):
    """`row` with its cell `index` (zero-based) replaced by `text`, every other byte kept: the
    cell's own edge white space too, so a row the writer has nothing to change for comes back
    byte for byte (the identity on a tree `--check` passes, since 2026-11-12)."""
    start, end = affected.cell_spans(row)[index]
    old = row[start:end]
    lead = old[:len(old) - len(old.lstrip())]
    trail = old[len(old.rstrip()):] if old.strip() else ""
    return row[:start] + (lead or " ") + text + (trail or " ") + row[end:]


def read_rows_file(path):
    """A row file as written: UTF-8 bytes, no newline translation (a `\r\n` kept)."""
    return path.read_bytes().decode("utf-8")


def row_name(row):
    """The stem a row's file is named by: the opening name of its File cell, its last path
    component less `.rs` (`support/a.rs` and `a.rs` are `a`, `transaction/` is `transaction`).
    None when the cell opens with no backticked name."""
    names = re.findall(r"`([^`]+)`", (affected.row_cells(row) or [""])[0])
    name = names[0].rstrip("/") if names else None
    return (name[:-3] if name.endswith(".rs") else name).rsplit("/", 1)[-1] if name else None


def write(root):
    """The rows rewritten: each row file's path to its new text, where it moves, and the
    counts. Only a row whose Modules or Tests cell changes is touched, and only that cell's
    text in it (`with_cell`): the Modules cell from the file's modules, the Tests cell's
    opening integer from the binary's tests where the source says them (`test_count`)."""
    reading = Reading(root)
    pinned = frozen(root)
    moved = {}
    counts = {"rows": 0, "naming none before": 0, "naming none after": 0,
              "through callers": {m: 0 for m in CALLER_WORDS},
              "left to the convention": {m: 0 for m in CALLER_WORDS},
              "test counts read from the source": 0, "test counts left to the author": 0}
    for path in sorted(p for p in (root / affected.nightly.ROWS_DIR).glob("*.md") if p.is_file()):
        text = read_rows_file(path)
        line = text.split("\n", 1)[0]
        cells = affected.row_cells(line)
        if not cells:
            continue
        had = len(cells) > affected.MODULES_CELL
        names = row_files(line)
        per_file = had and affected.shared_cell(cells[affected.MODULES_CELL - 1]) is not None
        parts = []
        for name in names:
            stem = Path(name).stem
            # a file's own part is kept; a shared row's union cell is no file's (#708 fold)
            held = (affected.row_modules(line, reading.named, stem)
                    if had and (len(names) == 1 or per_file) else set())
            own = reading.source(name)
            # a shared row's description is every file's, so its words say of no one file
            # that it exercises a caller's module: a shared row's part is its file's source
            added = reading.through_callers(name, cells[-1]) if len(names) == 1 else set()
            for m in CALLER_WORDS:
                counts["through callers"][m] += m in added
                reached = m not in own and bool(own & reading.callers[m])
                counts["left to the convention"][m] += reached and m not in added | held
            parts.append((stem, held | own | added | pinned.get(stem, set())))
        counts["rows"] += 1
        counts["naming none before"] += not (had and affected.row_modules(line, reading.named))
        counts["naming none after"] += not any(m for _, m in parts)
        modules = shared(parts) if len(parts) > 1 else cell(parts[0][1] if parts else set())
        new = line
        if not had:
            cells.insert(affected.MODULES_CELL - 1, modules)
            new = join_row(cells)
        elif cells[affected.MODULES_CELL - 1] != modules:
            new = with_cell(line, affected.MODULES_CELL - 1, modules)
        tests = counted(root, new, reading.tree.binaries)
        counts["test counts read from the source" if tests else "test counts left to the author"] += 1
        if tests and tests != affected.row_cells(new)[TESTS_CELL - 1]:
            new = with_cell(new, TESTS_CELL - 1, tests)
        if new != line:
            moved[path] = new + text[len(line):]
    return moved, counts


def counted(root, row, binaries):
    """The Tests cell `row` must carry, or None where it is the author's: a row of one
    binary whose cell opens with an integer and whose source says its tests (`test_count`)."""
    names, cells = row_files(row), affected.row_cells(row)
    if len(names) != 1 or "/" in names[0] or names[0] not in binaries or len(cells) < TESTS_CELL:
        return None
    return counted_cell(cells[TESTS_CELL - 1], test_count(root, names[0]))


def doubled_rows(rows):
    """The stems named in two or more rows of `tests/rows/` (#712): every reader keys the
    rows by the stem (`nightly.test_rows`, this check's reading too) and keeps the last, so
    an edit to another copy is never read, `support/a.rs` beside `a.rs` included. `rows` is
    `nightly.folder_rows`'s. One refusal per stem, naming its files and each row's file."""
    seen = {}
    for where, _, files in rows:
        for name, stem in files:
            names, at = seen.setdefault(stem, ([], []))
            if name not in names:
                names.append(name)
            if not at or at[-1] != where:
                at.append(where)
    return [f"{' and '.join(f'tests/{name}' for name in names)}: {len(at)} rows of the stem "
            f"`{stem}` in {ROWS}/, in {' and '.join(str(w).rsplit('/', 1)[-1] for w in at)}; one row per "
            f"stem (the readers key the rows by the stem and keep the last)"
            for stem, (names, at) in sorted(seen.items()) if len(at) > 1]


def form_refusals(root):
    """The folder's form (one row a file): a row file is one line, a table row, ending in a
    newline; it is named by its row's stem (`row_name`); every file its File cell names
    exists (a top-level name a test binary, a path under `tests/` or the tree); and
    `tests/CLAUDE.md`'s `## Files` section holds no row, which a rebase of an older change
    would put back there unread."""
    refusals = []
    folder = root / ROWS
    for path in sorted(folder.iterdir()) if folder.is_dir() else []:
        where = f"{ROWS}/{path.name}"
        if path.suffix != ".md" or not path.is_file():
            refusals.append(f"{where}: not a row file; the folder holds `<stem>.md` files alone")
            continue
        text = read_rows_file(path)
        line = text[:-1] if text.endswith("\n") else text
        # one line by every separator a reader of the rows splits at (`str.splitlines`)
        if len(text.splitlines()) != 1 or not text.endswith("\n") or not (
                line.startswith("| `") and line.rstrip("\r").endswith("|")):
            refusals.append(f"{where}: a row file is one line, its binary's table row "
                            f"(`| `<stem>.rs` | ... |`), ending in a newline")
            continue
        if row_name(line) != path.stem:
            refusals.append(f"{where}: its row's File cell opens with `{row_name(line)}`; a row "
                            f"file is named by its row's stem ({ROWS}/{row_name(line)}.md)")
        for name in re.findall(r"`([^`]+)`", affected.row_cells(line)[0]):
            here = [root / "tests" / name] + ([root / name] if "/" in name else [])
            if not any(p.is_file() or ("/" in name and p.is_dir()) for p in here):
                refusals.append(f"{where}: its row names `{name}`, which is no file of the tree; "
                                f"a row file with no test binary is removed with it")
    guide = root / "tests" / "CLAUDE.md"
    lines = read_rows_file(guide).split("\n") if guide.is_file() else []
    if any(line.strip() == "## Files" for line in lines):
        start, end = files_section(lines)
        refusals += [f"tests/CLAUDE.md:{i + 1}: a row in the guide's ## Files section; a "
                     f"binary's row is the one line of {ROWS}/<stem>.md"
                     for i in range(start, end) if lines[i].startswith("| `")]
    return refusals


def script_tests(root):
    """The tree's script tests, each path (POSIX, relative) by its file name: the files git
    holds or would add, or every file where `root` is no checkout (`walk`)."""
    return sorted(p.as_posix() for p in walk(root) if SCRIPT_TEST.fullmatch(p.name))


def script_row_files(line):
    """The files a script row names as its own: the code spans of its subject (the words
    before its first `: `, the whole row when it has none) that are a script test's name, a
    bare name read in the folder of the row's opening path. Empty when the row opens with no
    code span."""
    opening = re.match(r"`([^`]+)`", line)
    if not opening:
        return []
    folder = opening.group(1).rsplit("/", 1)[0] if "/" in opening.group(1) else ""
    subject = line.split(": ", 1)[0]
    names = [n for n in re.findall(r"`([^`]+)`", subject) if SCRIPT_TEST.fullmatch(n.rsplit("/", 1)[-1])]
    return [n if "/" in n or not folder else f"{folder}/{n}" for n in names]


def script_row_refusals(root):
    """The script tests' rows (`SCRIPT_ROWS`) held EQUAL to the tree's script tests: the
    folder's form (a `<stem>.md` file of one line ending in a newline, opening with a code span
    naming a script test of its stem), each row's files (`script_row_files`) script tests of the
    tree, each script test named by exactly one row, no two script tests of one stem, and the
    tests' guide naming no script test but `NAMED_IN_GUIDE`'s."""
    refusals, named = [], {}
    tests = script_tests(root)
    stems = {}
    for path in tests:
        stems.setdefault(Path(path).stem, []).append(path)
    for stem, paths in sorted(stems.items()):
        if len(paths) > 1:
            refusals.append(f"{' and '.join(paths)}: two script tests of the stem `{stem}`; a row "
                            f"is found by its test's stem ({SCRIPT_ROWS}/{stem}.md): rename one")
    folder = root / SCRIPT_ROWS
    for path in sorted(folder.iterdir()) if folder.is_dir() else []:
        where = f"{SCRIPT_ROWS}/{path.name}"
        if path.suffix != ".md" or not path.is_file():
            refusals.append(f"{where}: not a row file; the folder holds `<stem>.md` files alone")
            continue
        text = read_rows_file(path)
        files = script_row_files(text)
        if len(text.splitlines()) != 1 or not text.endswith("\n") or not files:
            refusals.append(f"{where}: a script test's row is one line, a paragraph opening with "
                            f"the test file's path (`.github/scripts/<stem>.py` ...), ending in a "
                            f"newline")
            continue
        if Path(files[0]).stem != path.stem:
            refusals.append(f"{where}: its row opens with `{files[0]}`; a row file is named by its "
                            f"opening test's stem ({SCRIPT_ROWS}/{Path(files[0]).stem}.md)")
        for name in files:
            if name not in tests:
                refusals.append(f"{where}: its row names `{name}`, which is no script test of the "
                                f"tree; a row with no test file is removed or renamed with it")
            named.setdefault(name, []).append(where)
    for path in tests:
        rows = named.get(path, [])
        if not rows:
            refusals.append(f"{path}: no row in {SCRIPT_ROWS}/ (its row is the one line of "
                            f"{SCRIPT_ROWS}/{Path(path).stem}.md, opening with `{path}`), and no "
                            f"paragraph of tests/CLAUDE.md")
        elif len(rows) > 1:
            refusals.append(f"{path}: named by {len(rows)} rows, {' and '.join(rows)}; one row a "
                            f"test file")
    guide = root / "tests" / "CLAUDE.md"
    lines = read_rows_file(guide).split("\n") if guide.is_file() else []
    stems = {Path(p).stem for p in tests}
    seen = set()
    for i, line in enumerate(lines):
        found = set(GUIDE_SCRIPT_NAME.findall(line)) | {
            f"{word}.py" for word in GUIDE_SCRIPT_STEM.findall(line) if word in stems}
        found = {name.rsplit("/", 1)[-1] for name in found}
        seen |= found
        refusals += [f"tests/CLAUDE.md:{i + 1}: names `{name}`, a script test; a script test's "
                     f"words are its row ({SCRIPT_ROWS}/<stem>.md), not a paragraph of the guide"
                     for name in sorted(found - set(NAMED_IN_GUIDE))]
    held = {Path(p).name for p in tests}
    if guide.is_file():
        refusals += [f"{Path(__file__).name}: NAMED_IN_GUIDE lists `{name}`, which tests/CLAUDE.md "
                     f"no longer names; remove the entry"
                     for name in sorted((set(NAMED_IN_GUIDE) & held) - seen)]
    return refusals


HEADER = ("| File | Tests | Feature Gate | Modules | Description |\n"
          "| ------ | ------: | ------------- | ------- | ------------- |\n")


def table(root):
    """The rows as the one table they were: the header, then each row file's line in
    file-name order (for a reader; no machine reads it)."""
    return HEADER + "".join(f"{line}\n" for _, line, _ in affected.nightly.folder_rows(root))


def check(root):
    """The refusals: the folder's form (`form_refusals`), a stem named in two rows (#712), a
    binary without a row, a row naming fewer modules than its source, a shared row without a
    part for the file, a row dropping a frozen module, a frozen pair naming no binary, a
    Tests cell that is not its binary's count where the source says it."""
    reading = Reading(root)
    rows = reading.tree.rows
    pinned = frozen(root)
    refusals = (form_refusals(root) + doubled_rows(affected.nightly.folder_rows(root))
                + script_row_refusals(root))
    for binary in reading.tree.binaries:
        if binary not in rows:
            refusals.append(f"tests/{binary}.rs: no row in {ROWS}/ (its row is the one line of "
                            f"{ROWS}/{binary}.md); {SENTENCE}")
            continue
        row = rows[binary]
        cells = affected.row_cells(row)
        if len(row_files(row)) > 1 and len(cells) > affected.MODULES_CELL:
            parts = affected.shared_cell(cells[affected.MODULES_CELL - 1])
            if parts is None or binary not in parts:
                refusals.append(f"tests/{binary}.rs: its row is shared and its Modules cell has no "
                                f"part for it (`{binary}.rs`: ...); {SENTENCE}")
                continue
        named = affected.row_modules(row, reading.named, binary)
        missing = reading.source(binary) - named
        if missing:
            refusals.append(f"tests/{binary}.rs: its row does not name {', '.join(sorted(missing))}; "
                            f"{SENTENCE}")
        dropped = pinned.get(binary, set()) - named
        if dropped:
            refusals.append(f"tests/{binary}.rs: its row drops {', '.join(sorted(dropped))}, frozen "
                            f"in {FROZEN.as_posix()} (the caller clause's judgment)")
        tests = counted(root, row, reading.tree.binaries)
        if tests and tests != cells[TESTS_CELL - 1]:
            refusals.append(f"tests/{binary}.rs: its row's Tests cell reads `{cells[TESTS_CELL - 1]}` "
                            f"and its source holds {test_count(root, binary)[0]} "
                            f"tests that run; the writer sets the cell "
                            f"(python3 -B .github/scripts/rows_from_sources.py)")
    for stem in sorted(set(pinned) - set(reading.tree.binaries)):
        refusals.append(f"{FROZEN.as_posix()}: {stem} names no integration binary")
    return refusals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=cli_paths.output_path, default=Path("."))
    parser.add_argument("--check", action="store_true", help="refuse, write nothing")
    parser.add_argument("--table", action="store_true",
                        help="print the rows as one table, in file-name order; write nothing")
    args = parser.parse_args()
    if args.table:
        sys.stdout.write(table(args.root))
        return 0
    if args.check:
        refusals = check(args.root)
        for refusal in refusals:
            print(refusal)
        print(f"{len(refusals)} refusals")
        return 1 if refusals else 0
    moved, counts = write(args.root)
    for path, text in moved.items():
        path.write_bytes(text.encode("utf-8"))
        print(f"rewrote {path.relative_to(args.root).as_posix()}")
    for key, value in counts.items():
        print(f"{key}: {value}")
    missing = sorted(set(Reading(args.root).tree.binaries) - set(affected.Tree(args.root).rows))
    print(f"binaries without a row (a description is an author's): {len(missing)} {' '.join(missing)}")
    tests = script_tests(args.root)
    rowless = [t for t in tests if t not in {n for p in sorted((args.root / SCRIPT_ROWS).glob("*.md"))
                                             for n in script_row_files(read_rows_file(p))}]
    print(f"script tests without a row (a description is an author's): {len(rowless)} {' '.join(rowless)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""The Test Suite's plan on a pull request: the test targets its changed files reach (#667).

The night's reach rule (`nightly_mutants.py`, #666) maps a changed path to the
measured sources it re-mutates; this maps a changed path to the test targets
that can see it: the integration binaries (`tests/*.rs`), the unit tests
(`--lib`), the doc tests, the memory binary and the tracing step's three. It
reuses the night's readings (`test_rows`, `is_doc`, `is_test_only`,
`callers`) and runs as its own script because its question is the inverse one:
the night asks which mutants a change can create, this which tests can fail.

A pull request runs the reached targets; the whole suite runs on a push to a
line, on the scheduled run, on a dispatch and a tag's call, when the plan says everything, and on the
landing run, which the sequencer marks with the `full-suite` label
(docs/lanes/ci-speed-4.md). A group of the merge queue (`--group BASE HEAD`) is read by the
same rule over the group's own diff, every pull request queued in it: a docs-only group gets
the plan a docs-only pull request gets, and any other group, or one whose diff cannot be read,
the whole suite (`group_plan`). Both read a change one way (`read_change`): each path whole, and
a symbolic link, a submodule, a document a tracked link points at, or a document a compilation
reads the whole suite. Which documents a compilation reads is not guessed from the sources: the
compiler says it, in the dep-info of a build, and the build script in what it tells cargo; and
`documents` (the third operation) keeps the record of them, `docs/compiled-documents.txt`, equal
to that over every build the Test Suite makes; `slice-reads` (the fourth) holds every file the
slices' builds of `tests-feature-sets` read to what this plan counts as compiled.
"""

import argparse
import functools
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import tomllib

# The modules beside this file are found in its own folder, searched ahead of every other,
# also under `python3 -I`, which leaves a script's folder off the import path. That folder is
# trusted: it is the checkout this script was fetched in and run from, never a tree it is
# pointed at to read or measure.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cli_paths  # noqa: E402
import feature_sets  # noqa: E402
import nightly_mutants as nightly  # noqa: E402

# A change to these can move any test's verdict.
EVERYTHING = {
    "Cargo.toml": "the manifest: a dependency, a feature or a profile reaches every target",
    "Cargo.lock": "the resolved graph",
    "build.rs": "the build script runs before every target",
    "src/lib.rs": "the crate root: every module, its re-exports and the crate docs",
    "src/error.rs": "the one Error every module returns and every test compares",
    ".github/workflows/ci.yml": "the Test Suite's own steps",
    ".github/scripts/affected_tests.py": "this plan",
    "rust-toolchain.toml": "the toolchain",
    "rust-toolchain": "the toolchain",
}
EVERYTHING_UNDER = {
    "src/error/": "the Error enum's parts",
    ".cargo/config": "cargo's configuration: every build (`.cargo/mutants.toml` and `.cargo/mutants.d/` are the night's alone)",
    ".config/": "nextest's configuration",
}
# Run apart from the integration step, each by a step of its own (tests/arch_ci_runs_every_test.rs).
APART = {"memory_profiling", "wire_tracing_sink", "script_read_in_place_peak_601",
         "script_read_in_place_differential_601"}
# The memory step's binaries (dhat's global allocator; `--all-features`): #601 step 3's peak pin.
MEMORY = ("memory_profiling", "script_read_in_place_peak_601")
# The tracing step's binaries (`--all-features`, which carries `tracing`; #672), and #601
# step 3's differential, gated on the unstable `a8-read-in-place` that feature set carries.
TRACING = ("wire_tracing_sink", "wire_error_frames", "fixtures_replay",
           "script_read_in_place_differential_601")
# The trees a compilation of the package reads besides its documents and the paths that reach
# everything: its targets' sources and the fuzz tree, whose corpus and generator's sources tests
# and unit tests take in by `include_bytes!` and `#[path]`. A change of a file that is no
# document outside them, of no document a compilation reads (the record) and of none of
# `BUILD_JOB_SCRIPTS` moves no build (`compiles`). What a build reads is the compiler's word,
# never a reading of the sources: `documents` refuses a file outside them that the builds of
# `SUITE_BUILDS` or the build script read, and `slice-reads` one that a slice's build of
# `tests-feature-sets` reads (`slice_reads_command`, which holds the argument).
COMPILED_TREES = ("src/", "tests/", "benches/", "examples/", "fuzz/")
# The scripts the job `tests-feature-sets` runs beside this plan, and this plan's own modules:
# each can move what that job builds or how it reads the verdict (held to their imports by
# test_affected_tests.py).
BUILD_JOB_SCRIPTS = (".github/scripts/feature_sets.py", ".github/scripts/cli_paths.py",
                     ".github/scripts/nightly_mutants.py", ".github/scripts/mutants_entries.py")
# The files a build reads that no build of `tests-feature-sets` reads, each with why: its
# builds are `cargo check`, and Clippy's configuration is read by `clippy-driver` alone.
LINT_ONLY = {"clippy.toml": "Clippy's configuration: `clippy-driver` reads it, `rustc` never"}
# Names too common to stand for one file when a source names them alone.
GENERIC_NAMES = {"CLAUDE.md", "README.md", "mod.rs", "main.rs", "lib.rs", "Cargo.toml"}
LABEL = "full-suite"
# The one Markdown file a gate of `lint` reads: the ratchet measures it (tools/ratchet/src/tree.rs).
MEASURED_MARKDOWN = {"README.md"}
# The trees a gate of `lint` runs as its own code: the ratchet's (tools/ratchet/run), whose
# Markdown is never docs only either (#688 fold).
GATE_TREES = ("tools/ratchet/",)


def binaries(root):
    """The integration binaries: every top-level `tests/*.rs`, by stem."""
    return sorted(p.stem for p in (root / "tests").glob("*.rs"))


def module_sources(root, file):
    """The file and every module file it declares, transitively (`mod x;`, `#[path]`)."""
    seen, todo = [], [Path(file)]
    declaration = re.compile(
        r'(?:#\[path\s*=\s*"([^"]+)"\]\s*)?(?:pub(?:\([^)]*\))?\s+)?mod\s+([a-z0-9_]+)\s*;')
    while todo:
        path = todo.pop()
        if path in seen or not (root / path).is_file():
            continue
        seen.append(path)
        text = (root / path).read_text(errors="replace")
        is_root = path.parent == Path("tests") and path.suffix == ".rs"
        home = path.parent if is_root or path.name == "mod.rs" else path.with_suffix("")
        for attribute, name in declaration.findall(text):
            if attribute:
                todo.append(Path(os.path.normpath(path.parent / attribute)))
            else:
                todo += [home / f"{name}.rs", home / name / "mod.rs"]
    return [str(p) for p in seen]


def reexports(root):
    """The crate root's `pub use <module>::...` names, each to its module."""
    text = (root / "src" / "lib.rs").read_text(errors="replace")
    names = {}
    for module, body in re.findall(r"pub use ([a-z_]+)::(\{[^}]*\}|[A-Za-z_]+)", text):
        for item in re.split(r"[{},\s]+", body):
            # a function as a type: `bsv_rs::sha256`, `bsv_rs::sign` (#708 fold: the fourteen
            # lowercase names went uncounted, against the convention's "a crate-root re-export")
            if item and item != "as" and (item[0].isupper() or re.fullmatch(r"[a-z_][a-z0-9_]*", item)):
                names[item] = module
    return names


def crate_groups(text, crate):
    """The bodies of `<crate>::{...}` groups, nested braces kept."""
    bodies = []
    for match in re.finditer(rf"\b{re.escape(crate)}::\{{", text):
        depth, end = 1, match.end()
        while end < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[end], 0)
            end += 1
        bodies.append(text[match.end():end - 1])
    return bodies


def group_heads(body):
    """The leading name of each top-level item of a `use` group (`script::{A, B}` gives `script`)."""
    heads, depth, item = [], 0, ""
    for c in re.sub(r"//[^\n]*", "", body) + ",":
        depth += {"{": 1, "}": -1}.get(c, 0)
        if c == "," and depth == 0:
            head = re.match(r"\s*([A-Za-z_]\w*)", item)
            heads += [head.group(1)] if head else []
            item = ""
        else:
            item += c
    return heads


def used_modules(text, modules, exported):
    """The crate's top-level modules a test source names: a `bsv_rs::<m>` path, or a root
    re-export named through the crate (`bsv_rs::Name`, an item of a `bsv_rs::{...}` group;
    `bsv_rs as x` reads `x::` the same). A re-exported name met anywhere else is no use (#706:
    the word reading took `WalletFaultFamily::Transport` for `auth` and a comment's "Address"
    for `script`); a glob `bsv_rs::*` keeps the word reading, the names it imports unlisted."""
    found = set()
    for crate in {"bsv_rs", *re.findall(r"\bbsv_rs\s+as\s+([a-z_]\w*)", text)}:
        heads = re.findall(rf"\b{re.escape(crate)}::([A-Za-z_]\w*)", text)
        for body in crate_groups(text, crate):
            heads += group_heads(body)
        found |= {m for m in heads if m in modules}
        found |= {exported[name] for name in heads if name in exported}
        if re.search(rf"\b{re.escape(crate)}::\*", text) and exported:
            types = sorted(n for n in exported if n[0].isupper())
            calls = sorted(n for n in exported if not n[0].isupper())
            if types:
                words = re.compile(r"\b(" + "|".join(map(re.escape, types)) + r")\b")
                found |= {exported[name] for name in words.findall(text)}
            if calls:
                # a function the glob imports is a bare call: `sign(`, never `.sign(`,
                # `x::sign(` or `fn sign(`
                bare = re.compile(r"(?<![\w.:])(?<!fn )(" + "|".join(map(re.escape, calls)) + r")\s*\(")
                found |= {exported[name] for name in bare.findall(text)}
    return found


# The `## Files` table's columns (#706): the module naming is the fourth cell.
MODULES_CELL = 4


# A table row's cells, the outer pipes dropped: a `|` inside a code span or escaped is text
# (`nightly_mutants.cell_spans`, the one splitter of the table's readers and writer).
row_cells = nightly.row_cells
cell_spans = nightly.cell_spans


def shared_cell(cell):
    """A shared row's Modules cell, file by file (#708 fold): `` `a.rs`: `m`, `n`; `b.rs`: none ``
    gives each file's stem to its modules' names; None when the cell names no file."""
    if not re.search(r"`[^`]+\.rs`", cell):
        return None
    parts = {}
    for part in cell.split(";"):
        names = re.findall(r"`([^`]+)`", part)
        if names and names[0].endswith(".rs"):
            parts[Path(names[0]).stem] = {n for n in names[1:] if not n.endswith(".rs")}
    return parts


def row_modules(row, modules, stem=None):
    """The modules a binary's row (`tests/rows/<stem>.md`) names: the backticked names of its Modules cell
    (#706). A path in the description (`src/<m>/`, `` `<m>::` ``) names nothing: the rows
    point at other files' witnesses that way (`src/identity/client_field_value_261_tests.rs`
    in an auth binary's row), which put a binary in a module it never reaches. A row of
    four cells is the table before #706 (read at an older commit, or a fixture of its
    shape), read by the night's two patterns as it was then; the guard refuses one in the
    tree (`tests/arch_tests_claude_rows_name_modules_706.rs`). A row shared by several files
    names each file's modules apart (`shared_cell`), and `stem`'s part is its reading: the
    row's union is no file's (#708 fold: the #537 and #544 rows put twelve binaries in
    modules their sources never name)."""
    cells = row_cells(row)
    if len(cells) > MODULES_CELL:
        cell = cells[MODULES_CELL - 1]
        shared = shared_cell(cell)
        if shared is not None:
            chosen = shared.get(stem, set()) if stem else set().union(*shared.values())
            return chosen & modules
        return set(re.findall(r"`([a-z_]+)`", cell)) & modules
    named = set(re.findall(r"src/([a-z_]+)/", row)) | set(
        re.findall(r"`(?:crate::|bsv_rs::|bsv::)?([a-z_]+)::", row))
    return named & modules


# One token of a Rust source that can hold a quote: a comment, a raw string
# (`r#"..."#`), a string, a char literal (`'"'`); a lifetime (`'a`) matches none.
TOKEN = re.compile(r"""//[^\n]*|/\*.*?\*/|(?<![\w])b?r(#*)"(.*?)"\1|"((?:[^"\\]|\\.)*)"|'(?:\\[^']{1,10}|[^'\\\n])'""",
                   re.DOTALL)


def strings(text):
    """The string literals of a Rust source, in order, read past comments and char literals."""
    return [raw if quote is None else quote
            for _, raw, quote in ((m.group(1), m.group(2), m.group(3)) for m in TOKEN.finditer(text))
            if raw is not None or quote is not None] if text else []


def literals(text):
    """The directories a source reads under: a `format!` template's directory
    (`"/tests/vectors/{}.json"` gives `tests/vectors`) always, and every other literal
    when the source walks a tree (`read_dir`); a word that happens to name a directory
    (`"docs"`, `"tests"` as a JSON key) is no read."""
    walks = re.search(r"\bread_dir\b", text) is not None
    found = set()
    for literal in strings(text):
        if "{" in literal:
            literal = literal.split("{", 1)[0].rpartition("/")[0]
        elif not walks:
            continue
        found.add(literal.lstrip("/").removeprefix("./").rstrip("/"))
    return found


def literal_text(text):
    """The source's string literals alone, one per line: a file is read by a literal,
    never by a comment that names it, nor by a literal holding whitespace, which is a
    sentence, a message or a command (#689: `arch_ci_lines`'s needle `case "$file" in
    Cargo.toml | CHANGELOG.md) ;;` and its message read no file; no tracked path holds a space)."""
    return "\n".join(s for s in strings(text) if not re.search(r"\s", s))


def names_path(text, path):
    """True when `text` names `path`: its whole path, or (for a distinctive name, or any
    file under `tests/`) its name whole, or its directory two deep under `tests/` (#666 F3)."""
    target = Path(path)
    # the whole path, not the tail of a longer one (`CLAUDE.md` inside `tests/CLAUDE.md`);
    # `\Z`, never `$`, which also matches before a newline: the text is one literal per line,
    # so `$` read the previous literal's last character as this path's (#680 fold). A slash
    # opening a literal (`concat!(env!("CARGO_MANIFEST_DIR"), "/README.md")`) is a path
    # joined to the manifest directory: the text holds no quotes, so the literal's start is
    # the text's start or a newline.
    for match in re.finditer(re.escape(path), text):
        before = text[max(0, match.start() - 2):match.start()]
        if not re.search(r"[\w./-]\Z", before) or before in ("/", "\n/"):
            return True
    if path.startswith("tests/") or target.name not in GENERIC_NAMES:
        if re.search(rf"(?<![\w.-]){re.escape(target.name)}(?![\w-])", text):
            return True
    if path.startswith("tests/"):
        directory = target.parent.relative_to("tests")
        return len(directory.parts) >= 2 and f"{directory.as_posix()}/" in text
    return False


class Tree:
    """The head tree's readings, each read once."""

    def __init__(self, root):
        self.root = root
        self.binaries = binaries(root)
        self.modules = {p.name for p in (root / "src").iterdir() if p.is_dir()}
        self.exported = reexports(root)
        self.rows = nightly.test_rows(root)
        self.sources = {b: module_sources(root, f"tests/{b}.rs") for b in self.binaries}
        self.texts = {b: "\n".join((root / s).read_text(errors="replace") for s in sources)
                      for b, sources in self.sources.items()}
        self.literal_texts = {b: literal_text(t) for b, t in self.texts.items()}
        self.uses = {b: used_modules(t, self.modules, self.exported) | row_modules(
            self.rows.get(b, ""), self.modules, b) for b, t in self.texts.items()}
        # `os.path.isdir`, never `Path.is_dir`: a literal longer than a file name (a BEEF hex
        # string) raises `OSError` (ENAMETOOLONG) from `Path.is_dir` on Python 3.11 to 3.13,
        # the runner's 3.12 among them; `os.path.isdir` answers False on any `OSError` (#680 fold)
        self.directories = {b: {d for d in literals(t) if d and d != "." and (
            os.path.isdir(root / d) or os.path.isdir(root / "tests" / d))}
            for b, t in self.texts.items()}
        library = [p for p in sorted((root / "src").rglob("*.rs"))]
        self.library = {str(p.relative_to(root)): p.read_text(errors="replace") for p in library}
        self.library_literals = {f: strings(t) for f, t in self.library.items()}

    def walkers(self, path):
        """The binaries whose sources name a directory `path` lies under (a tree they walk)."""
        def under(d):
            return any(path == f"{base}" or path.startswith(f"{base}/") for base in (d, f"tests/{d}"))
        return {b for b, ds in self.directories.items() if any(under(d) for d in ds)}

    def namers(self, path):
        """The binaries whose sources name `path` or declare it as a module."""
        return {b for b, t in self.literal_texts.items()
                if path in self.sources[b][1:] or names_path(t, path)}

    def callers(self, module):
        """The modules whose non-test sources name `crate::<module>` (the one-level graph)."""
        sources = {f for f in self.library if len(f.split("/")) > 2 and not nightly.is_test_only(f, self.root)}
        calling = nightly.callers(module, sources, lambda f: self.library[f])
        return {f.split("/")[1] for f in calling} - {module}

    def direct(self, module):
        """The binaries that name `module` themselves: a `bsv_rs::<module>` path, a crate-root
        re-export of it, or their row (`tests/rows/<stem>.md`) naming it or a file of it. The
        night's selection for its files (#685, decided 2026-11-03)."""
        return {b for b, used in self.uses.items() if module in used}

    def users(self, module):
        """The modules naming `crate::<module>` and the binaries that use `module` or one of
        them: a library change's reach on a pull request, where a build and not a run per
        mutant is the cost (the night's selection is `direct`, without the callers' level)."""
        calling = self.callers(module)
        return calling, {b for b, used in self.uses.items() if used & ({module} | calling)}

    def library_names(self, path):
        """True when a library source names `path` (an `include_str!` of a vector, a unit test's
        fixture), so the unit tests can see it."""
        for source, found in self.library_literals.items():
            for literal in found:
                if literal and os.path.normpath(Path(source).parent / literal) == path:
                    return True
            if names_path("\n".join(found), path):
                return True
        return False


def changed_rows(base_rows, head_rows):
    """The binaries whose row (`tests/rows/<stem>.md`) differs between the base and the head."""
    return {stem for stem in set(base_rows) | set(head_rows)
            if base_rows.get(stem) != head_rows.get(stem)}


def row_stems(path, base_rows, head_rows):
    """The stems a changed rows path can move: every stem for `tests/CLAUDE.md` (the rows
    lived there until they moved to `tests/rows/`), and for a row file the stem it is named
    by with every stem its row names at the base and at the head (a shared row's files)."""
    if path == "tests/CLAUDE.md":
        return set(base_rows) | set(head_rows)
    own = Path(path).stem
    rows = [table.get(own, "") for table in (base_rows, head_rows)]
    return {own} | {stem for row in rows for _, stem in nightly.row_names(row)}


def reach(changed, root=Path("."), base_rows=None, tree=None):
    """Each changed path to the targets it reaches.

    Returns the plan: `everything` (the path that reaches every target, or None),
    `lib`, `doc`, `binaries` (each to the changed paths and reasons that reach it)
    and `reasons` (each changed path to what it reaches and why). `base_rows` is the
    base's rows as a table's text (`nightly.base_rows_text`): a changed row reaches its
    binary (a row file by the stems its row names, `row_stems`), and the rows
    decide nothing else here than which binaries a library change reaches, which the
    head's rows decide (None when the base has none: every row is new). `tree` is the
    head tree's readings when the caller holds them already (the night's selection, #685).
    """
    tree = tree or Tree(root)
    plan = {"everything": None, "lib": False, "doc": False, "binaries": {}, "reasons": {}}

    def add(binary_set, path, why):
        for b in sorted(binary_set):
            if b in tree.binaries:
                plan["binaries"].setdefault(b, []).append(f"{path}: {why}")

    moved = None
    for path in sorted(changed):
        whole = whole_reason(path)
        if whole:
            plan["everything"] = path
            plan["reasons"][path] = {"reaches": "everything", "why": whole}
            continue
        reached, why = set(), []
        # the walkers of src/ read its Rust sources (`tests/arch_support/mod.rs` keeps the `.rs`
        # files; `arch_tests_claude_rows_name_modules_706` lists the module directories): a
        # module's Markdown is documentation no walk reads (#689)
        walkers = set() if path.startswith("src/") and is_documentation(path) else tree.walkers(path)
        namers = tree.namers(path) - walkers
        if path.startswith("src/") and not nightly.is_doc(path):
            plan["lib"] = plan["doc"] = True
            module = path.split("/")[1]
            if path.endswith(".rs") and nightly.is_test_only(path, root):
                why.append("a test-only module: the unit tests alone compile it")
            elif module in tree.modules:
                calling, users = tree.users(module)
                reached |= users
                why.append(f"src/{module}/ and, one level, the modules naming crate::{module} "
                           f"({', '.join(sorted(calling)) or 'none'}): {len(users)} binaries use them")
            else:
                plan["everything"] = path
                plan["reasons"][path] = {"reaches": "everything", "why": "a crate-root source"}
                continue
        elif nightly.is_rows_path(path):
            if moved is None:
                base_table = nightly.test_rows(root, base_rows or "")
                moved = changed_rows(base_table, tree.rows), base_table
            rows = moved[0] & row_stems(path, moved[1], tree.rows)
            reached |= rows
            why.append(f"the test rows: the {len(rows)} binaries whose row changed")
        elif path.startswith("tests/") and path.count("/") == 1 and path.endswith(".rs"):
            stem = Path(path).stem
            if stem in tree.binaries:
                reached.add(stem)
                why.append("a test binary: itself")
            else:
                why.append("a removed test binary: nothing left to run")
        elif tree.library_names(path):
            plan["lib"] = plan["doc"] = True
            why.append("named by a library source: the unit and doc tests")
        reached |= walkers | namers
        if namers:
            why.append(f"named by {len(namers)} binaries' sources")
        if walkers:
            why.append(f"under a directory {len(walkers)} binaries walk")
        if not why:
            why.append("no target compiles or names it" if not nightly.is_doc(path)
                       else "documentation no test reads" if is_documentation(path)
                       else "no test reads it; a gate's record or tree, never docs only")
        add(reached, path, "; ".join(why))
        plan["reasons"][path] = {"reaches": sorted(reached & set(tree.binaries)),
                                 "why": "; ".join(why)}
    if plan["everything"]:
        plan.update(lib=True, doc=True, binaries={b: [f"{plan['everything']}: everything"]
                                                  for b in tree.binaries})
    plan["all_binaries"] = tree.binaries
    plan["compiles"] = compiles(root, changed)
    return plan


def whole_reason(path):
    """Why a change of `path` reaches every target (`EVERYTHING`, `EVERYTHING_UNDER`), or None."""
    return EVERYTHING.get(path) or next(
        (why for prefix, why in EVERYTHING_UNDER.items() if path.startswith(prefix)), None)


def compiles(root, changed):
    """Whether a change of the paths `changed` can move a build of the package (#1772's job
    `tests-feature-sets`): a path under `COMPILED_TREES` that is no document, a document a
    compilation reads (a line of the record of the tree at `root`, either part), the record
    itself (a line taken out of it is judged by that job's `slice-reads`), or one of
    `BUILD_JOB_SCRIPTS`. A record that cannot be read is not read as an empty one."""
    try:
        recorded = set(record_lines((Path(root) / RECORD).read_text(encoding="utf-8")))
    except (OSError, UnicodeError):
        return True
    return any(p in recorded if is_documentation(p)
               else p.startswith(COMPILED_TREES) or p in BUILD_JOB_SCRIPTS or p == RECORD
               for p in changed)


def counted(root, path):
    """Whether a change of `path` alone plans the build of `tests-feature-sets`: the plan's own
    two answers that say so, a path that reaches everything (`finish`) and `compiles`."""
    return whole_reason(path) is not None or compiles(root, [path])


def finish(plan, changed, whole_reason=None):
    """The plan as the workflow reads it."""
    if whole_reason:
        plan.update(everything=whole_reason, lib=True, doc=True,
                    binaries={b: [whole_reason] for b in plan["all_binaries"]})
    reached = sorted(plan["binaries"])
    integration = [b for b in reached if b not in APART]
    return {
        "schema_version": 1,
        "changed": sorted(changed),
        "everything": plan["everything"] is not None,
        "why_everything": plan["everything"],
        "lib": plan["lib"],
        "doc": plan["doc"],
        "integration": integration,
        "memory": any(b in reached for b in MEMORY),
        "tracing": any(b in reached for b in TRACING),
        "src_changed": any(p.startswith("src/") and not nightly.is_doc(p) for p in changed),
        "build": plan["everything"] is not None or plan["lib"] or plan["doc"] or bool(reached),
        "compiles": plan["everything"] is not None or plan.get("compiles", True),
        "reached": {b: plan["binaries"][b] for b in reached},
        "total": len(plan["all_binaries"]),
        "reasons": plan["reasons"],
    }


def is_documentation(path):
    """A path a docs-only change may touch (#668, the #688 fold): Markdown (`*.md`, under
    `docs/` or anywhere), other than the Markdown a gate measures and any file of a gate's
    own tree. A file under `docs/` that is not Markdown is data a tool reads, never docs only:
    `docs/ratchets/tree.json` holds the mutation floors the ratchet judges against the base
    (`tools/ratchet/src/floors.rs`), and a pull request lowering one that skipped the ratchet
    would land red on the line's next scheduled run;
    `docs/dependents.lock` is the dependents job's list, the census JSON the oracle's."""
    return (path.endswith(".md") and path not in MEASURED_MARKDOWN
            and not path.startswith(GATE_TREES))


def docs_only(result, runs=()):
    """A docs-only change (#668): every changed path documentation (`is_documentation`),
    nothing everything, no unit or doc test, and none of `runs` (the binaries a job runs by
    name) reached. An empty change is not docs-only."""
    return (bool(result["changed"])
            and all(is_documentation(p) for p in result["changed"])
            and not result["everything"] and not result["lib"] and not result["doc"]
            and not set(result["reached"]) & set(runs))


# The modes of a diff's entry that are no file: a symbolic link and a submodule.
LINK, SUBMODULE = "120000", "160000"
DIFF_LINK = "the change holds a symbolic link: the whole suite"
DIFF_SUBMODULE = "the change holds a submodule: the whole suite"
DIFF_LINKED = "a changed document is what a tracked symbolic link points at: the whole suite"
DIFF_LINK_UNFOLLOWED = "a tracked symbolic link leaves the tree or never ends: the whole suite"
HOPS = 40
# The record of the documents a compilation reads, one path a line, written and held by
# `documents` from the dep-info of a build.
RECORD = "docs/compiled-documents.txt"
DIFF_COMPILED = f"a changed document is one a compilation reads ({RECORD}): the whole suite"
DIFF_RECORD_UNREAD = f"{RECORD} could not be read: the whole suite"


def git_bytes(repo, *command):
    return subprocess.check_output(["git", *command], cwd=repo, stderr=subprocess.DEVNULL)


def diff_entries(repo, *revisions):
    """The entries of a diff, each `(old mode, new mode, path)`, read with `-z`: a path is
    taken whole, whatever whitespace it holds, so a name that ends in a space after `.md` is
    not read as the document before the space. Both sides of a move are entries
    (`--no-renames`). An answer that is not in git's raw form raises `ValueError`."""
    fields = git_bytes(repo, "diff", "--raw", "-z", "--no-abbrev", "--no-renames",
                       *revisions).split(b"\0")
    if fields.pop() != b"" or len(fields) % 2:
        raise ValueError("the diff is not in git's raw form")
    entries = []
    for meta, path in zip(fields[::2], fields[1::2]):
        parts = meta.decode("ascii", "replace").split(" ")
        if len(parts) != 5 or not parts[0].startswith(":") or meta.startswith(b"::") or not path:
            raise ValueError("the diff is not in git's raw form")
        entries.append((parts[0][1:], parts[1], path.decode("utf-8", "backslashreplace")))
    return entries


def followed(path, links):
    """`path` with every tracked link on its way followed (`links`, each link's path to its
    target's text): the path of the tree it comes to, `""` the root, and `None` when it leaves
    the tree, is absolute or does not end within `HOPS` links."""
    waiting, done, hops = path.split("/"), [], HOPS
    while waiting:
        part = waiting.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            if not done:
                return None
            done.pop()
            continue
        done.append(part)
        target = links.get("/".join(done))
        if target is not None:
            hops -= 1
            if hops < 0 or target.startswith("/"):
                return None
            done.pop()
            waiting = target.split("/") + waiting
    return "/".join(done)


def linked_reason(repo, head, documents):
    """Why `documents`, the documents a change touches, are no docs-only change by the tracked
    symbolic links of `head`'s tree (of the index when `head` is `None`, a change read in the
    working tree), or `None`: a link may be what a build or a test reads, whatever its own
    name, so a document it points at (itself, or a folder holding it, through any link on the
    way) is read as the link is; one that cannot be followed inside the tree is not read as
    pointing at nothing."""
    if not documents:
        return None
    links = {}
    listing = (("ls-tree", "-r", "-z", "--full-tree", head) if head else
               ("ls-files", "-s", "-z", "--full-name", ":/"))
    for row in git_bytes(repo, *listing).split(b"\0"):
        meta, _, path = row.partition(b"\t")
        fields = meta.decode("ascii", "replace").split(" ")
        # `ls-tree`: mode, type, object; `ls-files -s`: mode, object, stage
        mode, blob = fields[0], fields[2 if head else 1] if len(fields) == 3 else ""
        if mode == LINK:
            links[path.decode("utf-8", "backslashreplace")] = git_bytes(
                repo, "cat-file", "blob", blob).decode("utf-8", "backslashreplace")
    for link in sorted(links):
        target = followed(link, links)
        if target is None:
            return DIFF_LINK_UNFOLLOWED
        if any(target in ("", d) or d.startswith(target + "/") for d in documents):
            return DIFF_LINKED
    return None


def record_lines(text):
    """The paths of the record's text: every line but an empty one and a `#` comment."""
    return [line for line in text.split("\n") if line and not line.startswith("#")]


def compiled_reason(root, changed):
    """Why `changed`, a change whose every path is a document, is no docs-only change by the
    record of the tree at `root` (`RECORD`), or `None`: a document a compilation reads is part
    of what is built, and a record that cannot be read is not read as an empty one. A change
    that holds another path is no docs-only change already and is planned by what it reaches,
    and the record itself is no document, so no docs-only change moves a line of it."""
    if not changed or not all(is_documentation(p) for p in changed):
        return None
    try:
        recorded = set(record_lines((root / RECORD).read_text(encoding="utf-8")))
    except (OSError, UnicodeError):
        return DIFF_RECORD_UNREAD
    return DIFF_COMPILED if recorded & set(changed) else None


def read_change(root, repo, head, *revisions):
    """A change as both doors read it, a pull request's and a group's: its paths, and the
    reason it is the whole suite whatever those paths are named, or `None`. An entry that is a
    symbolic link on either side, an entry that is a submodule on either side, a document a
    tracked symbolic link points at (`linked_reason`) and a document a compilation reads
    (`compiled_reason`, by the record of the tree at `root`) each mean the whole suite: none
    is a document's words alone, though its name may end in `.md`."""
    entries = diff_entries(repo, *revisions)
    changed = [path for _, _, path in entries]
    modes = {mode for old, new, _ in entries for mode in (old, new)}
    reason = (DIFF_SUBMODULE if SUBMODULE in modes else DIFF_LINK if LINK in modes
              else linked_reason(repo, head, [p for p in changed if is_documentation(p)])
              or compiled_reason(root, changed))
    return changed, reason


def changed_files(root, repo, revisions):
    """A pull request's change (`read_change`), `revisions` the range `A..B` or `A...B`, read
    to `B`'s tree, or one revision, the working tree's change against it."""
    head = (revisions.split("..")[-1].lstrip(".") or "HEAD") if ".." in revisions else None
    return read_change(root, repo, head, revisions)


def base_of(repo, revisions):
    """The diff's base: `A` of `A..B`, the merge base of `A...B`."""
    if "..." in revisions:
        left, right = revisions.split("...", 1)
        return subprocess.check_output(["git", "merge-base", left, right or "HEAD"],
                                       cwd=repo, text=True).strip()
    return revisions.split("..", 1)[0]


def show(repo, revision, path):
    shown = subprocess.run(["git", "show", f"{revision}:{path}"], cwd=repo, text=True,
                           capture_output=True, check=False)
    return shown.stdout if shown.returncode == 0 else None


# A commit id as the merge queue's event gives it (SHA-1 or SHA-256), nothing else.
COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
GROUP_WHOLE = "a group of the merge queue that is not docs only: the whole suite"
GROUP_UNREAD = "a group of the merge queue whose diff could not be read: the whole suite"


def whole_plan(root, reason, changed=()):
    return finish({"everything": None, "lib": True, "doc": True, "binaries": {}, "reasons": {},
                   "all_binaries": binaries(root)}, list(changed), reason)


def group_plan(root, history, base, head, runs=()):
    """A group of the merge queue, from its base commit to its head (the tree checked out at
    `root`): the plan of its diff when that diff is docs only (`docs_only`, the rule a pull
    request is read by), and the whole suite otherwise. A read that fails never narrows the
    run: a base or a head that is no commit id, a head that is not the checkout, a diff git
    cannot give, and an empty diff (no change is no docs-only change) each plan everything.
    So does a change that is no document's words alone whatever its paths are named
    (`read_change`: a symbolic link, a submodule, a document a tracked link points at, a
    document a compilation reads)."""
    try:
        if not (COMMIT.fullmatch(base or "") and COMMIT.fullmatch(head or "")):
            raise ValueError("the group's base or head is no commit id")
        checked_out = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=history,
                                              text=True, stderr=subprocess.DEVNULL).strip()
        if checked_out != head:
            raise ValueError("the group's head is not the tree checked out")
        changed, reason = read_change(root, history, head, base, head)
        result = (whole_plan(root, reason, changed) if reason else
                  finish(reach(changed, root, nightly.base_rows_text(history, base)), changed))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"the group's diff was not read ({error})")
        return whole_plan(root, GROUP_UNREAD)
    return result if reason or docs_only(result, runs) else whole_plan(root, GROUP_WHOLE)


def plan_command(args):
    root, history = args.repo, args.git or args.repo
    runs = [r for r in (args.runs or "").split(",") if r]
    if getattr(args, "group", None):
        result = group_plan(root, history, *args.group, runs=runs)
        return write_plan(args, result, result["changed"], runs)
    changed, whole = ([], args.whole) if args.whole else changed_files(root, history, args.range)
    if whole:
        return write_plan(args, whole_plan(root, whole, changed), changed, runs)
    base_rows = nightly.base_rows_text(history, base_of(history, args.range))
    return write_plan(args, finish(reach(changed, root, base_rows), changed), changed, runs)


def write_plan(args, result, changed, runs):
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(f"changed files: {len(changed)}; everything: {result['everything']}"
          f"{' (' + result['why_everything'] + ')' if result['everything'] else ''}")
    print(f"unit: {result['lib']}; doc: {result['doc']}; memory: {result['memory']}; "
          f"tracing: {result['tracing']}")
    print(f"integration binaries reached: {len(result['integration'])} of "
          f"{result['total'] - len(APART)}")
    print(f"build: {result['build']}; compiles: {result['compiles']}; "
          f"docs only: {docs_only(result, runs)}")
    for path, why in result["reasons"].items():
        print(f"  {path}: {why['why']}")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            output.writelines(f"{key}={value}\n" for key, value in outputs(result, runs).items())
    return 0


def outputs(result, runs=()):
    """The step outputs the workflow's conditions read (`steps.plan.outputs.<key>`); every key
    a condition of `ci.yml` names is one of these or one its plan step writes itself
    (test_affected_tests.py, `WorkflowKeyTests`)."""
    flag = {True: "true", False: "false"}
    written = {"whole": flag[bool(result["everything"])], "build": flag[bool(result["build"])],
               "docs_only": flag[docs_only(result, runs)]}
    written.update({key: flag[bool(result[key])] for key in ("lib", "doc", "memory", "tracing")})
    written["reached"] = str(len(result["integration"]))
    written["tests"] = " ".join(f"--test {b}" for b in result["integration"])
    return written


def check(plan, metadata):
    """The reached set against the whole: every name an integration target, and some
    reached when a library source changed. Returns the refusals."""
    whole = {t["name"] for p in metadata["packages"] for t in p["targets"] if "test" in t["kind"]}
    errors = [f"{b}: reached, but no integration target of that name" for b in plan["integration"]
              if b not in whole]
    if plan["src_changed"] and not plan["integration"] and not plan["everything"]:
        errors.append("a library source changed and the plan reaches no integration binary")
    if plan["everything"] and set(plan["integration"]) != whole - APART:
        errors.append("the plan says everything but lists another set")
    return errors, whole


def check_command(args):
    plan = json.loads(args.plan.read_text())
    metadata = json.loads(args.metadata.read_text())
    errors, whole = check(plan, metadata)
    print(f"reached {len(plan['integration'])} of the whole {len(whole)} integration binaries "
          f"({len(APART)} run apart): {' '.join(plan['integration']) or 'none'}")
    for error in errors:
        print(f"::error::{error}")
    return 1 if errors else 0


RECORD_HEADER = """\
# The documents a compilation reads, one path a line: every tracked file that is a document by
# the plan's rule (`is_documentation`, .github/scripts/affected_tests.py) that the dep-info of
# a build names, that the build script names as a file it reads (`cargo:rerun-if-changed`), or
# that an `include` form under src/ names where a doc test can stand. A change of one of them is
# no docs-only change. Written by
# `python3 -B .github/scripts/affected_tests.py documents --dep-info <target dir> --write`
# after the builds its `SUITE_BUILDS` names (the Test Suite's two feature sets of every target,
# and the library of the two wasm32 slices), and held equal to them by the same command without
# `--write`, the last line of `lint`'s Clippy step. Never edited by hand, but for its last part.
"""
# The record's last part: the documents only a slice's build of `tests-feature-sets` reads.
SLICE_PART = """\
# Read by the build of a slice of `tests (feature sets)` alone, under a `cfg` the builds above
# leave out: a line is added here by hand when `slice-reads`, that job's last step, names its
# document, and taken out when it names the line as read by no slice. `--write` keeps this part.
"""


def record_parts(text):
    """The record's two parts, each its paths: the builds of `SUITE_BUILDS`' (`documents`) and
    the slices' alone (`SLICE_PART`, `slice-reads`). A record with no `SLICE_PART` is all the
    first part."""
    first, _, last = text.partition(SLICE_PART)
    return record_lines(first), record_lines(last)


def record_text(first, last):
    """The record as `documents --write` writes it, its two parts' paths sorted."""
    return (RECORD_HEADER + "".join(f"{p}\n" for p in sorted(first)) + SLICE_PART
            + "".join(f"{p}\n" for p in sorted(last)))
# A site that takes a file into a compilation, and the forms its path is read in: one literal,
# from the source's folder, or one literal joined to the manifest's folder or to the build's
# own (`OUT_DIR`, outside the tree).
SITE = re.compile(r"\binclude(?:_str|_bytes)?!\s*[(\[{]")
STRING = r'"((?:[^"\\]|\\.)*)"'
CLOSED = re.compile(rf'\s*(?:{STRING}|concat!\s*\(\s*env!\s*\(\s*"(CARGO_MANIFEST_DIR|OUT_DIR)"\s*,?\s*\)\s*,'
                    rf'\s*{STRING}\s*,?\s*\))\s*,?\s*[)\]}}]')

def dep_info_names(text):
    """The files a dep-info file names: rustc writes each as a rule of its own with nothing
    after the colon (`src/../docs/notes.md:`), a space in a name escaped."""
    return [line[:-1].replace("\\ ", " ") for line in text.split("\n")
            if line.endswith(":") and not line.startswith("#")]


def within(root, path):
    """`path` as a path of the tree at `root`, or `None` when it is outside it."""
    relative = os.path.relpath(path, root)
    return None if relative == ".." or relative.startswith("../") else relative


def tree_paths(root, name, folder=""):
    """The paths of the tree at `root` that a compilation's name of a file stands for: the
    name as written (from `folder`; a compilation of the crate runs in the manifest's folder)
    and the file every symbolic link on its way comes to. The compiler names a file as its
    source does, so a document read through a link is named by the link."""
    written = os.path.normpath(os.path.join(root, folder, name))
    real = within(os.path.realpath(root), os.path.realpath(written))
    return {p for p in (within(root, written), real) if p}


def target_files(target, pattern):
    """The files under the target folder `target` that `pattern` matches, in order: a folder so
    named (a crate's `changelog.d`, under a checkout cargo keeps there) is no file of a build."""
    return sorted(p for p in Path(target).rglob(pattern) if p.is_file())


def dep_info_paths(root, target):
    """Each path of the tree the dep-info files under `target` name, with the file naming it.
    A file that names a file that is not there is left out whole: it is a build's of another
    tree (a state of this one that is gone, or a crate built in a folder of its own, whose
    names are from that folder)."""
    for file in target_files(target, "*.d"):
        names = dep_info_names(file.read_text(errors="replace"))
        if not all(os.path.exists(os.path.join(root, name)) for name in names):
            continue
        for name in names:
            for path in tree_paths(root, name):
                yield path, str(file)


def dep_info_documents(root, target, tracked):
    """The tracked documents the dep-info files under `target` name, each to the files that
    name it (`dep_info_paths`)."""
    found = {}
    for path, file in dep_info_paths(root, target):
        if path in tracked and is_documentation(path):
            found.setdefault(path, set()).add(file)
    return found


def read_unseen(path):
    """Whether `path`, a file a build reads, is one `compiles` would not see: no document
    (the record holds those), under none of `COMPILED_TREES` and no path that reaches
    everything, nor one of `LINT_ONLY`."""
    return not (is_documentation(path) or path.startswith(COMPILED_TREES) or path in EVERYTHING
                or path.startswith(tuple(EVERYTHING_UNDER)) or path in LINT_ONLY)


def unseen_refusal(path, where):
    return (f"{where}: reads {path}, outside {', '.join(COMPILED_TREES)} and every path that "
            "reaches everything: a change of it alone would plan no build (`compiles`)")


# The builds whose compilations the record covers, each a command of `lint`'s Clippy step (a
# unit test holds them to it): the Test Suite's tests under its two feature sets (every feature;
# `full,http,websocket`, where a `cfg(not(feature = ..))` of a feature only the first turns on
# still stands), the examples and the benches, and the library of the two wasm32 slices of rule
# 6. Each is (its command, the target triple or None for the host, the feature arguments, the
# kind of target whose dep-info shows the build was made). A target folder that holds no build
# of one fails, by name: what that build compiles is unseen.
SUITE_BUILDS = (
    ("cargo clippy --all-targets --all-features -- -D warnings",
     None, ("--all-features",), "test-integration-test-"),
    ('cargo clippy --all-targets --features "full,http,websocket" -- -D warnings',
     None, ("--features", "full,http,websocket"), "test-integration-test-"),
    ("cargo check --lib --target wasm32-unknown-unknown --no-default-features --features "
     '"auth,wallet,transaction,overlay,socketio,wasm"',
     "wasm32-unknown-unknown", ("--no-default-features", "--features",
                                "auth,wallet,transaction,overlay,socketio,wasm"), "lib-"),
    ('cargo check --lib --target wasm32-unknown-unknown --no-default-features --features '
     '"full,wasm"',
     "wasm32-unknown-unknown", ("--no-default-features", "--features", "full,wasm"), "lib-"),
)
# The package whose build script's saved output is read (cargo's folder of a unit's build).
PACKAGE = "bsv-rs"
RERUN = ("cargo:rerun-if-changed=", "cargo::rerun-if-changed=")


def feature_set(root, arguments):
    """The features a build of the manifest at `root` turns on under cargo's feature
    `arguments`: the named ones, `default` unless refused, and every feature they name in
    turn (a `dep:` or `crate/feature` entry turns on no feature of this package)."""
    with open(root / "Cargo.toml", "rb") as manifest:
        table = tomllib.load(manifest).get("features", {})
    if "--all-features" in arguments:
        return set(table)
    named = [] if "--no-default-features" in arguments else ["default"]
    if "--features" in arguments:
        named += arguments[arguments.index("--features") + 1].split(",")
    found = set()
    while named:
        feature = named.pop()
        if feature in table and feature not in found:
            found.add(feature)
            named += [entry for entry in table[feature] if "/" not in entry and ":" not in entry]
    return found


def unit_builds(target):
    """Each build of the package's units the target folder holds, as (the triple, or None for
    the host; the kind of the unit, its fingerprint's name; its features), read from the
    fingerprint cargo keeps beside each unit's dep-info (`build/<package>/<unit>/fingerprint`)."""
    found = set()
    for fingerprint in target_files(target, f"build/{PACKAGE}/*/fingerprint/*.json"):
        try:
            features = frozenset(json.loads(json.loads(fingerprint.read_text())["features"]))
        except (OSError, ValueError, KeyError, TypeError):
            continue
        parts = fingerprint.relative_to(target).parts
        triple = next((t for _, t, _, _ in SUITE_BUILDS if t in parts), None)
        found.add((triple, fingerprint.name, features))
    return found


def unseen_builds(root, target):
    """The commands of `SUITE_BUILDS` the target folder holds no build of."""
    made = unit_builds(target)
    return [command for command, triple, arguments, kind in SUITE_BUILDS
            if not any(t == triple and name.startswith(kind) and features == feature_set(
                root, arguments) for t, name, features in made)]


def build_script_documents(root, target, tracked):
    """The tracked documents the package's build script tells cargo it reads, each to the saved
    outputs that name them, and the refusals. A build script's inputs are in no dep-info: they
    are what it prints as `cargo:rerun-if-changed` (`build/<package>/<unit>/run/stdout`), a
    folder standing for every file under it, and a build script that prints none is run again
    on a change of any file of the package, so it may read any document: refused. An output that
    names a file that is not there is a build of another tree, left out as a dep-info file is."""
    found, refusals = {}, []
    outputs = target_files(target, f"build/{PACKAGE}/*/run/stdout")
    if (root / "build.rs").exists() and not outputs:
        refusals.append(f"no saved output of the build script under {target} "
                        f"(build/{PACKAGE}/<unit>/run/stdout): the files it reads are unseen")
    for output in outputs:
        lines = output.read_text(errors="replace").splitlines()
        named = [line.split("=", 1)[1] for line in lines if line.startswith(RERUN)]
        if not named:
            refusals.append(f"{output}: the build script names no file it reads "
                            "(`cargo:rerun-if-changed`), so cargo runs it again on a change of "
                            "any file of the package and it may read any document")
            continue
        if not all(os.path.exists(os.path.join(root, name)) for name in named):
            continue
        for name in named:
            for path in tree_paths(root, name):
                refusals += [unseen_refusal(path, output)] if path in tracked and read_unseen(
                    path) else []
                under = "" if path == "." else path.rstrip("/") + "/"
                for document in (p for p in tracked if p == path or p.startswith(under)):
                    if is_documentation(document):
                        found.setdefault(document, set()).add(str(output))
    return found, refusals


def site_documents(root, tracked, compiled):
    """The tracked documents an `include` form names where a doc test can stand, each to its
    sites, and the refusals. rustdoc compiles the doc tests and writes no dep-info on a stable
    toolchain, so this one build is read by its text, and closed: every `include` form in a
    tracked Rust source under `src/` (a doc comment's and an item's alike, so one under
    `cfg(doctest)` too) and in a Markdown file a compilation reads (`compiled`, whose code
    blocks are doc tests) names its file by one literal, alone or joined to the manifest's
    folder or the build's own, and a form that reads another way is refused, never passed
    over."""
    found, refusals = {}, []
    sources = [p for p in sorted(tracked) if p.startswith("src/") and p.endswith(".rs")]
    for source in sources + sorted(p for p in compiled if p.endswith(".md")):
        try:
            text = (root / source).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for site in SITE.finditer(text):
            where = f"{source}:{text.count(chr(10), 0, site.start()) + 1}"
            closed = CLOSED.match(text, site.end())
            plain, base, joined = closed.groups() if closed else (None, None, None)
            if not closed or (plain is not None and source.endswith(".md")):
                refusals.append(f"{where}: an `include` form whose file is not one literal, alone "
                                "or joined to `env!(\"CARGO_MANIFEST_DIR\")` (in Markdown, the "
                                "joined form): a doc test could take a document in unseen")
                continue
            if base == "OUT_DIR":
                continue
            paths = (tree_paths(root, plain, os.path.dirname(source)) if joined is None
                     else tree_paths(root, joined.lstrip("/")))
            refusals += [unseen_refusal(p, where) for p in sorted(paths)
                         if p in tracked and read_unseen(p)]
            named = sorted(p for p in paths if is_documentation(p))
            for path in named:
                if path in tracked:
                    found.setdefault(path, set()).add(where)
            if named and not tracked & set(named):
                refusals.append(f"{where}: names {named[0]}, a document that is not tracked")
    return found, refusals


def documents_command(args):
    """`documents`: the record against the builds (`--dep-info`, the target folder of the
    builds `SUITE_BUILDS` names). It prints each document a compilation or the build script
    reads with what names it; `--write` writes the record, and without it a document read with
    no line, a line no compilation reads, a build not made and a refusal each fail."""
    root = args.repo
    tracked = {p.decode("utf-8", "backslashreplace") for p in git_bytes(
        root, "ls-files", "-z").split(b"\0") if p}
    names = [n for file in target_files(args.dep_info, "*.d")
             for n in dep_info_names(file.read_text(errors="replace"))]
    if not any(within(root, os.path.join(root, n)) == "src/lib.rs" for n in names):
        print(f"::error::no dep-info under {args.dep_info} names src/lib.rs: no build to read")
        return 1
    found = dep_info_documents(root, args.dep_info, tracked)
    refusals = [f"no build under {args.dep_info} of `{command}`: the documents it compiles "
                "are unseen" for command in unseen_builds(root, args.dep_info)]
    scripted, refused = build_script_documents(root, args.dep_info, tracked)
    compiled = {p for n in names for p in tree_paths(root, n) if p in tracked} | set(scripted)
    sites, refused_sites = site_documents(root, tracked, compiled)
    refusals += refused + refused_sites
    unseen = {}
    for path, file in dep_info_paths(root, args.dep_info):
        if path in tracked and read_unseen(path):
            unseen.setdefault(path, set()).add(file)
    refusals += [unseen_refusal(path, f"{min(unseen[path])} (and {len(unseen[path]) - 1} more)")
                 for path in sorted(unseen)]
    for path, where in [*scripted.items(), *sites.items()]:
        found.setdefault(path, set()).update(where)
    for path in sorted(found):
        print(f"{path}: read by {', '.join(sorted(found[path]))}")
    try:
        text = (root / RECORD).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        text = None
    # the slices' part is `slice-reads`' to judge, and a document in it stays there
    first, last = record_parts(text) if text is not None else ([], [])
    expected = set(found) - set(last)
    if args.write:
        (root / RECORD).write_text(record_text(expected, last), encoding="utf-8")
        print(f"{RECORD}: {len(expected)} documents written, {len(last)} kept in the slices' part")
    elif text is None:
        refusals.append(f"{RECORD} could not be read")
    elif text != record_text(expected, last):
        recorded = set(first) | set(last)
        refusals += [f"{p}: a compilation reads it and {RECORD} has no line for it"
                     for p in sorted(set(found) - recorded)]
        refusals += [f"{p}: a line of {RECORD} that no compilation reads"
                     for p in sorted(set(first) - set(found))]
        if not set(found) - recorded and not set(first) - set(found):
            refusals.append(f"{RECORD} is not as `documents --write` writes it")
    for refusal in refusals:
        print(f"::error::{refusal}")
    if refusals:
        print(f"mend: python3 -B .github/scripts/affected_tests.py documents --dep-info "
              f"{args.dep_info} --write (after each of: "
              + "; ".join(f"`{command}`" for command, _, _, _ in SUITE_BUILDS) + ")")
    return 1 if refusals else 0


def slice_units(target):
    """Each unit of the package the target folder holds, as (its features, its dep-info files),
    read from the folder cargo keeps a unit in (`build/<package>/<unit>/`: the fingerprint's
    `features`, the dep-info under `out/`; the form 1.100.1 writes)."""
    units = []
    for fingerprint in target_files(target, f"build/{PACKAGE}/*/fingerprint/*.json"):
        try:
            features = frozenset(json.loads(json.loads(fingerprint.read_text())["features"]))
        except (OSError, ValueError, KeyError, TypeError):
            continue
        units.append((features, target_files(fingerprint.parent.parent, "*.d")))
    return units


def slice_reads(root, target, workflow):
    """The refusals of `slice-reads` over the target folder `target`, the slices the Clippy
    step of the workflow text `workflow` names (`feature_sets.clippy_slices`), and the count of
    the files of the tree their builds read."""
    tracked = {p.decode("utf-8", "backslashreplace") for p in git_bytes(
        root, "ls-files", "-z").split(b"\0") if p}
    slices = {frozenset(feature_set(root, ("--no-default-features", "--features", s))): s
              for s in feature_sets.clippy_slices(workflow)}
    if not slices:
        return ["the Clippy step names no slice: no build to read"], 0
    try:
        _, last = record_parts((root / RECORD).read_text(encoding="utf-8"))
    except (OSError, UnicodeError):
        return [f"{RECORD} could not be read"], 0
    exists = functools.cache(lambda name: os.path.exists(os.path.join(root, name)))
    paths = functools.cache(lambda name: tree_paths(root, name))
    built, read = set(), {}
    for features, files in slice_units(target):
        name = slices.get(features)
        if name is None:
            continue
        built.add(name)
        for file in files:
            names = dep_info_names(file.read_text(errors="replace"))
            # a file that names a file that is not there is a build of another tree
            if all(exists(n) for n in names):
                for path in (p for n in names for p in paths(n) if p in tracked):
                    read.setdefault(path, {}).setdefault(name, str(file))
    refusals = [f"no build of the slice `{s}` under {target}: what it reads is unseen"
                for s in slices.values() if s not in built]
    scripted, refused = build_script_documents(root, target, tracked)
    refusals += refused
    for path, outputs in scripted.items():
        read.setdefault(path, {}).setdefault("the build script", min(outputs))
    for path in sorted(p for p in read if not counted(root, p)):
        (name, file), *more = sorted(read[path].items())
        where = f"`{name}` ({file}{f', and {len(more)} more' if more else ''})"
        refusals.append(
            f"{path}: read by the build of the slice {where}, and {RECORD} has no line for it: "
            f"a change of it alone would plan no build; add it under the record's last part"
            if is_documentation(path) else
            f"{path}: read by the build of the slice {where}, outside "
            f"{', '.join(COMPILED_TREES)} and every path that reaches everything: a change of "
            "it alone would plan no build (`compiles`)")
    refusals += [f"{p}: a line of the last part of {RECORD} that no slice's build reads"
                 for p in sorted(set(last) - set(read))]
    return refusals, len(read)


def slice_reads_command(args):
    """`slice-reads`: what the builds of `tests-feature-sets` read, by the compiler's own
    account (the dep-info of each unit of the package under `--dep-info`, named by the slice
    whose features it was built with, and what the build script names), against what the plan
    counts as compiled (`counted`). A file of the tree that a slice's build reads and a change
    of which alone plans no build fails, by its name and its slice, and so does a line of the
    record's last part no slice reads and a slice with no build.

    Why this holds `compiles` whole, the builds no reading of the sources can see (a `cfg` only
    a slice turns on, a path built by a macro, a module's path under any form) among them: a
    document can come to be read by a build only through a change of a file a build already
    reads (a Rust source, a manifest, the build script), every such file is counted, and a
    counted change plans the build of every slice, so this step runs on the very change that
    makes a document read, and refuses it until the record has its line. After that a change
    of that document alone plans the build because it is listed, and a change that takes its
    line out of the record plans it because the record is counted too."""
    root = args.repo
    started = time.monotonic()
    refusals, count = slice_reads(
        root, args.dep_info, (root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    for refusal in refusals:
        print(f"::error::{refusal}")
    print(f"slice-reads: {count} files of the tree read by the slices' builds, "
          f"{len(refusals)} refused, in {time.monotonic() - started:.1f} s")
    return 1 if refusals else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="operation", required=True)
    planner = subs.add_parser("plan", help="the targets a diff reaches")
    planner.add_argument("--range", default="HEAD^1..HEAD",
                         help="the git diff revisions (on a pull request's merge ref, HEAD^1..HEAD)")
    planner.add_argument("--whole", help="run everything, for this reason (a push, a label)")
    planner.add_argument("--group", nargs=2, metavar=("BASE", "HEAD"),
                         help="a group of the merge queue: its base and head commits; a docs-only "
                              "diff gets its plan, any other group the whole suite")
    planner.add_argument("--repo", type=Path, default=Path("."), help="the tree the plan reads")
    planner.add_argument("--git", type=Path,
                         help="the repository the diff is read from (default: --repo)")
    planner.add_argument("--output", type=cli_paths.output_path, required=True)
    planner.add_argument("--runs", help="the binaries the job runs by name, comma-separated: "
                                        "a docs-only change reaches none of them (#668)")
    checker = subs.add_parser("check", help="the reached set within the whole")
    checker.add_argument("--plan", type=Path, required=True)
    checker.add_argument("--metadata", type=Path, required=True,
                         help="`cargo metadata --no-deps --format-version 1`'s output")
    recorder = subs.add_parser("documents", help="the record of the documents a compilation "
                                                 "reads, against the dep-info of a build")
    recorder.add_argument("--dep-info", type=Path, required=True,
                          help="the target folder of the builds `SUITE_BUILDS` names")
    recorder.add_argument("--repo", type=Path, default=Path("."), help="the tree the record is of")
    recorder.add_argument("--write", action="store_true", help="write the record")
    slicer = subs.add_parser("slice-reads", help="the files the slices' builds read, against "
                                                 "what the plan counts as compiled")
    slicer.add_argument("--dep-info", type=Path, required=True,
                        help="the target folder of the builds of `tests-feature-sets`")
    slicer.add_argument("--repo", type=Path, default=Path("."), help="the tree that was built")
    args = parser.parse_args()
    return {"plan": plan_command, "check": check_command, "documents": documents_command,
            "slice-reads": slice_reads_command}[args.operation](args)


if __name__ == "__main__":
    sys.exit(main())

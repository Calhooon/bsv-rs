#!/usr/bin/env python3
"""Every file and item a guide names is in the tree, and no guide's table states a file's line count (#1329).

A guide is a `CLAUDE.md` anywhere in the repository, and four pages that name files and
items as a guide does are read as one: the list of cross-SDK divergences
(`docs/DIVERGENCES.md`), the layout of the tree (`docs/LAYOUT.md`) and the contracts
(`docs/CONTRACTS.md`) and the rules of a change (`docs/RULES.md`), the last three holding what
the root guide carried, and the glossary of the terms the guides keep (`docs/GLOSSARY.md`,
#1330). So are the script
tests' rows (`tests/script_rows/<stem>.md`, #1330), paragraphs the tests' guide held. Its
prose is for a person to read; three kinds of fact in it can be checked by a machine, and
this script checks them:

1. A file path. A code span that names a file by an extension this tree holds (`.rs`,
   `.py`, `.json`, `.md`, ...) or a folder by a trailing `/` names one that exists. It is
   read relative to the folder of the section it stands under (a heading such as
   `### ec/ (...)`), to the guide's folder, to any folder above it, and then as the tail of
   a path under the guide's folder or anywhere in the tree; a `:12-30` line reference after
   it is dropped. A path under `.github/` (a workflow, a script) is read so too, though it
   opens with a dot. Another repository's file mostly carries an extension this tree does not
   read (the reference's `Spend.ts`, the node's `interpreter.cpp`) or is a BRC's numbered
   page (`wallet/0100.md`); the others are listed in `ELSEWHERE`, each with its reason.
2. An item. A code span that is a name or a path of names (`Beef::verify_valid`,
   `SighashCache`, `bounded_capacity()`, `debug_assert!`) names words each of which is a
   word of the tree's code: its `.rs`, `.py`, `.sh`, `.toml`, `.yml`, `.mjs` and `.json`
   files and their stems (a test binary is named by its file), a word `w` also read as the
   reader and writer pair `read_w` and `write_w` a guide writes once for both. A
   lower-camel name (`readVarIntNum`) is the reference's spelling and is not read, nor is a
   single lower-case word with no `_` (a feature, a value) or a fragment (`_with_budget`).
   Another SDK's name, or a name a guide records as removed, is listed in `ELSEWHERE`.
3. No line count in a table. A guide's table names files and items, never their size: a table
   whose header has a column headed `Lines` (`Lines`, `Lines (wc -l)`) is refused, and so is a
   cell that states a count of lines (`(357 lines)`, `~600 lines`) in a row that names a file.
   A file's size is bounded by the ratchet's ceiling (`docs/RATCHETS.md`), and a count a
   guide stated would move with every change to the file it names. A figure in a guide's
   prose is outside this check.

4. The rules form (#1330). Every guide below the root opens with the line `# Rules` and is
   its rules alone: beside blank lines it holds `## ` headings that group the rules, numbered
   rules (`1. ...`, with their indented continuation lines) and at most one line opening
   `Reference:` that names the reference files that decide. A table line, a fenced block, an
   issue or pull request number (`#` and digits, `bsv-rs#`, the word `PR`), a count of lines
   and any other line are refused. Each rule names, in a code span, a file of the tree that
   holds a test (`TEST_FILE`: a test under `tests/`, a `src/**/*_tests.rs` file, a
   `.github/scripts/test_*.py` script, a test under `tools/*/tests/`, a fuzz target), or says
   `no test:` and why. The guide is at most `RULES_CEILING` bytes. The checks above run on it
   as on any guide. A guide below the root whose first line is not `# Rules` is refused,
   naming it; the root guide and the pages are read by the checks above alone.

5. A citation resolves. A file of the tree outside the records (`RECORDS`: the changelog, the
   briefs under `docs/lanes/`, the design and census records) that cites a guide's rule by its number
   (`CLAUDE.md` and the word `rule` and a number) or its section by a `## ` heading or by a
   heading's words in double quotes (`CLAUDE.md`, "Checking a change") names a
   guide the tree holds and a rule or heading it holds; the root guide's rules are those of
   its `## Rules` section. A rule a guide gave up to the test that holds it is cited by that
   test, so the pointer cannot outlive what it points at.

`ELSEWHERE` is held too: an entry no guide names any more is a fault, so the list only holds
what a guide still says.

The script writes nothing: it prints every fault it finds and exits 1 if there is one
(`--check`, the form CI runs, reads the same). `test_guides_check.py` holds each check red on
a planted fault and the tree green; CI runs both in `checks`' plan step.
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
from nightly_mutants import cell_spans  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
GUIDE = "CLAUDE.md"
# The documents read as guides beside them: the list of cross-SDK divergences, the layout
# and the contracts the root guide carried, and the glossary.
DIVERGENCES = "docs/DIVERGENCES.md"
LAYOUT = "docs/LAYOUT.md"
CONTRACTS = "docs/CONTRACTS.md"
# The glossary of the terms the guides keep (#1330): it names files and items as a guide does.
GLOSSARY = "docs/GLOSSARY.md"
# The rules of a change, which hold what the root guide's rule 7 carried (#1330).
RULES = "docs/RULES.md"
PAGES = (DIVERGENCES, LAYOUT, CONTRACTS, RULES, GLOSSARY)
# The rows of the tests that are no Rust binary (`tests/script_rows/<stem>.md`, #1330), each
# a paragraph that stood in the tests' guide until it moved to a file of its own: read as a
# guide is, so a name it states is held as it was there.
SCRIPT_ROWS = "tests/script_rows"
# Folders no guide describes: build output, the VCS, dependencies.
SKIP_DIRS = {".git", "target", "node_modules", "artifacts"}
# The extensions a path of this tree is read by; another repository's files carry others
# (`.ts`, `.go`, `.cpp`, `.lean`), so a span naming one is not read as a path here.
PATH_EXTS = {"rs", "py", "toml", "yml", "yaml", "sh", "json", "md", "bin", "txt", "tsv", "mjs"}
# The files whose words are this tree's names: the code, its workflows and manifests, the
# recorders under `tests/support/` and the vectors they write.
CODE_EXTS = {".rs", ".py", ".sh", ".toml", ".yml", ".yaml", ".mjs", ".json"}
# Spans a guide writes that are no fact of this tree, each with its reason: a name the
# guide records as removed, another repository's file.
ELSEWHERE = {
    # go-sdk's names and folders, cited beside this crate's
    "ElectrumDecrypt": "go-sdk's",
    "ReadVarInt32": "go-sdk's",
    "ReadVarInt": "go-sdk's",
    "ReadRequestFrame": "go-sdk's",
    "MaxUint32": "go-sdk's",
    "NewTransactionFromBytes": "go-sdk's",
    "SetTxHash": "go-sdk's",
    "ErrSourceTransactionMismatch": "go-sdk's",
    "IsMultiSigOut": "go-sdk's",
    "NewMerklePath": "go-sdk's",
    "MergeRawTx": "go-sdk's",
    "ValidateTransactions": "go-sdk's",
    "ParseBeef": "go-sdk's",
    "NewTransactionFromBEEF": "go-sdk's",
    "NewBeefFromBytes": "go-sdk's",
    "NewMerklePathFromBinary": "go-sdk's",
    "ComputeRoot": "go-sdk's",
    "WriteResultFrame": "go-sdk's",
    "TotalCertificates": "go-sdk's",
    "CertificateFromBinary": "go-sdk's",
    "ErrScriptVerificationFailed": "go-sdk's",
    "CheckRedirect": "go-sdk's",
    "CompletedProtoWallet": "go-sdk's",
    "SignUnsigned": "go-sdk's",
    "HashToDirectlySign": "go-sdk's",
    "ValueAt": "go-sdk's",
    "WithHTTPClient": "go-sdk's",
    "ReadDeadline": "go-sdk's",
    "DeriveChild": "go-sdk's",
    # the TypeScript reference's (ts-stack) names and folders
    "OverlayBroadcastHTTPError": "the TypeScript reference's",
    "StorageDownloadError": "the TypeScript reference's",
    "ERR_PAYMENT_TRANSPORT": "the TypeScript reference's",
    "ERR_PAYMENT_REQUIREMENTS_CHANGED": "the TypeScript reference's",
    "PaymentTransportError": "the TypeScript reference's",
    "AsyncSessionManager": "the TypeScript reference's",
    "specs/wallet/fixtures/legacy-certificates.json": "the TypeScript reference's",
    # the node's (bitcoin-sv)
    "VERIFY_ALL": "the node's",
    "TX_INDEX": "the node's",
    # names a guide records as removed or as the form they had before
    "from_hex_ef_bounded": "recorded as removed",
    "a_stale_cached_entry_is_filed_under_its_bytes_hash_621": "recorded as removed",
    # files a run writes, never checked in
    "missed.txt": "written by a run",
    "run.json": "written by a run",
    "proto/h1/role.rs": "hyper's",
    "src/point.rs": "the sec1 crate's",
    "crates/overlay-engine/src/script_door.rs": "a dependent's (docs/DEPENDENTS.md)",
    "tests/beef_held_entry_852.rs": "the 0.8 line's witness of its row",
    "tests/vectors/beef_held_entry_852.json": "the 0.8 line's witness of its row",
}

SPAN = re.compile(r"(`+)(.+?)(?<!`)\1(?!`)")
FENCE = re.compile(r"^\s*(```|~~~)")
HEADING = re.compile(r"^#{1,6}\s+(.*)$")
NAME = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*::)*[A-Za-z_][A-Za-z0-9_]*!?(?:\(\))?$")
LOWER_CAMEL = re.compile(r"^[a-z][a-z0-9]*[A-Z][A-Za-z0-9]*$")
WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
PATHLIKE = re.compile(r"^[A-Za-z0-9_.\-/]+$")
LINE_REF = re.compile(r"(?::\d[\d,\-]*)+$")
# A count of lines a cell states: `357 lines`, `(~133 lines)`, `1,348 lines`.
LINE_COUNT = re.compile(r"(?<![\w.,])[~<]?\d[\d,]*\s+lines\b")
SIZE = "a guide names files and items, never their size"
# The rules form (#1330): its first line, its ceiling in bytes, and what it may hold.
RULES_HEADING = "# Rules"
RULES_CEILING = 6 * 1024
RULE = re.compile(r"^\d+\. \S")
REFERENCE = "Reference:"
# An issue or pull request number: `#843`, `bsv-rs#86`, the word `PR` or `PRs`.
ISSUE = re.compile(r"(?<![\w&])#\d|bsv-rs#|\bPRs?\b")
NO_TEST = re.compile(r"no test:\s*\S")
# 5. A citation of a guide's rule by number or of its section by heading: the guide's path, then
# the word `rule` and a number, a `## ` heading, or a heading's words in double quotes.
CITATION = re.compile(r"(?<![\w./-])(?P<guide>(?:[\w.-]+/)*(?:CLAUDE|RULES)\.md)`?(?:'s)?`?,?\s*`?"
                      r"(?:rule\s+(?P<rule>\d+)|(?P<heading>#{2,6} [^`)\"\n;,]+)|\"(?P<quoted>[A-Z][^\"\n]{0,80})\")")
RULE_NUMBER = re.compile(r"^(\d+)\. \S")
# The records: what was so when each was written, never re-pointed.
RECORDS = ("CHANGELOG.md", "changelog.d/", "HANDOFF.md", "docs/lanes/", "docs/design/", "docs/census/",
           "docs/releases/", "docs/CHECKPOINT-")
# A file that holds a test: a test binary or a test file under `tests/`, a `src/**/*_tests.rs`
# file, a script test, a test of a tool's own crate, a fuzz target.
TEST_FILE = re.compile(r"^(?:tests/(?!support/|arch_support/|common/)[A-Za-z0-9_/]+\.rs"
                       r"|src/[A-Za-z0-9_/]+_tests\.rs"
                       r"|\.github/scripts/test_[a-z0-9_]+\.py"
                       r"|tools/[A-Za-z0-9_\-]+/tests/[A-Za-z0-9_/]+\.rs"
                       r"|fuzz/fuzz_targets/[A-Za-z0-9_]+\.rs)$")


def walk(root):
    """Every file of the tree under `root`, relative, in sorted order: in a git checkout the
    files git holds or would add (`--cached --others --exclude-standard`, so build output and
    other ignored files are no part of it, and another repository checked out inside the tree
    is listed as its folder alone; a host's own ignore file is not read), else every file but
    the skipped folders', the hidden ones but `.github` and a folder holding its own `.git`
    entry (another checkout put inside the tree). `tests/arch_guides_1331.rs` reads the guides by the same rule."""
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


class Tree:
    """The repository as the checks read it: its files, its folders and its code's words."""

    def __init__(self, root):
        self.root = Path(root)
        self.files = walk(self.root)
        self.file_set = {f.as_posix() for f in self.files}
        self.dir_set = {p.as_posix() for f in self.files for p in f.parents if str(p) != "."}
        # A test binary or a module is named by its file's stem (the rows under `tests/rows/`).
        # The check's own tests plant names no guide may lean on, so their words are not the
        # tree's.
        code = [f for f in self.files if f.suffix in CODE_EXTS and f.name != "test_guides_check.py"]
        self.words = {f.stem for f in code}
        for f in code:
            self.words.update(WORD.findall((self.root / f).read_text(errors="replace")))

    def has_word(self, word):
        """A word of the code, or the shared tail of a reader and writer pair a guide writes
        once for both (`u16_le` for `read_u16_le` and `write_u16_le`)."""
        return word in self.words or f"read_{word}" in self.words or f"write_{word}" in self.words

    def guides(self):
        return [f for f in self.files if f.name == GUIDE or f.as_posix() in PAGES
                or (f.parent.as_posix() == SCRIPT_ROWS and f.suffix == ".md")]

    def resolve(self, guide, section, span):
        """The tree's file or folder a path span names from `guide` under `section` (a folder
        relative to the root, or None), or None when the tree holds none."""
        is_dir = span.endswith("/")
        text = span.strip("/")
        if not text or text in (".", ".."):
            return None
        held = self.dir_set if is_dir else self.file_set | self.dir_set
        bases = []
        if section is not None:
            bases.append(section)
        here = guide.parent
        bases.append(here)
        bases.extend(here.parents)
        for base in bases:
            candidate = os.path.normpath((base / text).as_posix())
            if candidate in held:
                return candidate + ("/" if candidate in self.dir_set and candidate not in self.file_set else "")
        tail = "/" + text
        prefix = "" if str(here) == "." else here.as_posix() + "/"
        for scope in (prefix, ""):
            for f in sorted(held):
                if f.startswith(scope) and ("/" + f).endswith(tail):
                    return f + ("/" if f in self.dir_set and f not in self.file_set else "")
        return None


def is_path(span):
    """A span read as a path of this tree: path characters alone, a known extension or a
    trailing slash, no scheme or home, no glob; of the paths that open with a dot, those
    under `.github/` alone (the workflows and their scripts)."""
    if not PATHLIKE.match(span):
        return False
    if span.startswith(("/", "~", ".")) and not span.startswith(("./", "../", ".github/")):
        return False
    if span.endswith("/"):
        return len(span) > 1
    name = span.rsplit("/", 1)[-1]
    if "." not in name:
        return False
    stem, ext = name.rsplit(".", 1)
    # A BRC is a numbered page of its own repository (`wallet/0100.md`).
    return ext in PATH_EXTS and not (ext == "md" and stem.isdigit())


def name_words(span):
    """The words of a name span this check reads, or [] for a span that is no name of this
    tree's kind (a lower-camel reference name, a bare short word)."""
    if not NAME.match(span):
        return []
    body = span.rstrip("()").rstrip("!")
    parts = body.split("::")
    # A fragment of a name (`_with_budget`, `sibling_`) names a family, not an item.
    if body.startswith("_") or body.endswith("_"):
        return []
    if any(LOWER_CAMEL.match(p) for p in parts):
        return []
    # A lone word with no underscore, no capital and no call is ordinary text in a span (a
    # feature, a value, a keyword): read only names that look like items.
    if len(parts) == 1 and "_" not in body and body.islower() and not span.endswith(("()", "!")):
        return []
    return parts


def section_dir(tree, guide, heading):
    """The folder a heading names (`### ec/ (secp256k1)` under `src/primitives/`)."""
    for token in re.findall(r"`?([A-Za-z0-9_./\-]+/)`?", heading):
        candidate = os.path.normpath((guide.parent / token.strip("/")).as_posix())
        if candidate in tree.dir_set:
            return Path(candidate)
    return None


def spans(line):
    return [m.group(2).strip() for m in SPAN.finditer(line)]


def file_spans(cell):
    return [s for s in spans(cell) if is_path(LINE_REF.sub("", s))]


def check_guide(tree, guide, used, elsewhere, text=None):
    """The faults of one guide as `(line number, message)`. `text` is read as the guide's in
    place of its file (the tests' planted faults on a real guide)."""
    faults = []
    if text is None:
        text = (tree.root / guide).read_text()
    if is_rules_form(guide, text):
        faults.extend(rules_form_faults(tree, guide, text))
    fenced = False
    section = None
    in_table = False
    for number, line in enumerate(text.split("\n"), 1):
        if FENCE.match(line):
            fenced = not fenced
            continue
        if fenced:
            continue
        heading = HEADING.match(line)
        if heading:
            section = section_dir(tree, guide, heading.group(1))
        stripped = line.strip()
        if stripped.startswith("|"):
            cells = [line[a:b].strip() for a, b in cell_spans(line)]
            if not in_table:
                in_table = True
                if any(re.match(r"lines\b", c.strip("* ").lower()) for c in cells):
                    faults.append((number, f"a `Lines` column: {SIZE}; drop the column"))
            elif not set(stripped) <= set("|-: ") and any(file_spans(c) for c in cells):
                for cell in cells:
                    for count in LINE_COUNT.finditer(cell):
                        faults.append((number, f"`{count.group(0)}` beside a file: {SIZE}; "
                                               f"drop the count"))
        else:
            in_table = False
        for span in spans(line):
            bare = LINE_REF.sub("", span)
            if span in elsewhere or bare in elsewhere:
                used.add(span if span in elsewhere else bare)
                continue
            if is_path(bare):
                if tree.resolve(guide, section, bare) is None:
                    faults.append((number, f"`{span}`: no such file or folder in the tree"))
                continue
            missing = [w for w in name_words(span) if not tree.has_word(w)]
            if missing:
                faults.append((number, f"`{span}`: no item named "
                                       + ", ".join(f"`{w}`" for w in missing) + " in the code"))
    return faults


def is_rules_form(guide, text):
    """A guide below the root whose first line is `# Rules` (#1330)."""
    return guide.name == GUIDE and guide.as_posix() != GUIDE \
        and text.split("\n", 1)[0].rstrip() == RULES_HEADING


# What marks a file as holding a test: a Rust test, a proptest block, a fuzz target, a Python
# test case.
TEST_MARK = re.compile(r"#\[(?:tokio::)?test\b|\bproptest!|\bfuzz_target!|^\s*def test_", re.M)


def holds_a_test(tree, path):
    """`path` (a file of the tree) is a test file by its place and holds a test."""
    if not TEST_FILE.match(path) or path not in tree.file_set:
        return False
    return bool(TEST_MARK.search((tree.root / path).read_text(errors="replace")))


def rules_form_faults(tree, guide, text):
    """The faults of a guide in the rules form as `(line number, message)` (#1330)."""
    faults = []
    size = len(text.encode())
    if size > RULES_CEILING:
        faults.append((1, f"{size} bytes, over the rules form's ceiling of {RULES_CEILING}: "
                          f"a rule a test can hold is that test"))
    rules = []  # each [first line number, its text]
    references = 0
    fenced = False
    for number, line in enumerate(text.split("\n"), 1):
        stripped = line.strip()
        if FENCE.match(line):
            fenced = not fenced
            faults.append((number, "a fenced block: the rules form holds rules alone"))
            continue
        if number == 1 or not stripped:
            continue
        if fenced:
            continue
        if ISSUE.search(line):
            faults.append((number, "an issue or pull request number: history is the changelog's"))
        if LINE_COUNT.search(line):
            faults.append((number, f"a count of lines: {SIZE}"))
        if stripped.startswith("|"):
            faults.append((number, "a table line: the rules form holds rules alone"))
            continue
        if line.startswith("## "):
            rules.append(None)
            continue
        if RULE.match(line):
            rules.append([number, line])
            continue
        if line.startswith(REFERENCE):
            references += 1
            if references > 1:
                faults.append((number, f"a second `{REFERENCE}` line: one names every reference"))
            rules.append(None)
            continue
        if line[:1].isspace() and rules and rules[-1] is not None:
            rules[-1][1] += "\n" + line
            continue
        faults.append((number, "a line that is no rule, no `## ` heading and no "
                               f"`{REFERENCE}` line: the rules form holds rules alone"))
    for rule in (r for r in rules if r is not None):
        number, body = rule
        named = []
        for span in spans(body):
            bare = LINE_REF.sub("", span)
            if is_path(bare):
                found = tree.resolve(guide, None, bare)
                if found and holds_a_test(tree, found):
                    named.append(found)
        if not named and not NO_TEST.search(body):
            faults.append((number, "a rule that names no test file of the tree (in a code span) "
                                   "and says no `no test:` with why"))
    return faults


def form_faults(tree):
    """A fault for each guide below the root that is not in the rules form, as
    `path:1: message`."""
    return [f"{g.as_posix()}:1: a guide below the root opens with the line `{RULES_HEADING}` and "
            f"holds its rules alone"
            for g in tree.guides() if g.name == GUIDE and g.as_posix() != GUIDE
            and not is_rules_form(g, (tree.root / g).read_text())]


def cited_guide(tree, named):
    """The guide of the tree a citation's path names (the path itself, else the one file whose
    path ends in it), or None."""
    if named in tree.file_set:
        return named
    found = [f for f in tree.file_set if f.endswith("/" + named)]
    return found[0] if len(found) == 1 else None


def rule_numbers(text):
    """The numbers of a guide's rules: those of its `## Rules` section where it has one (the
    root guide's reading order is numbered too), else of every numbered line."""
    lines = text.splitlines()
    if "## Rules" in lines:
        start = lines.index("## Rules") + 1
        end = next((i for i in range(start, len(lines)) if lines[i].startswith("## ")), len(lines))
        lines = lines[start:end]
    return {int(m.group(1)) for m in (RULE_NUMBER.match(line) for line in lines) if m}


def citation_faults(tree):
    """A fault for each citation of a guide's rule by its number or of its section by its
    heading, outside the records, that the guide does not hold, as `path:line: message`."""
    faults = []
    for f in tree.files:
        path = f.as_posix()
        if (f.suffix not in CODE_EXTS and f.suffix != ".md") or path.startswith(RECORDS) \
                or f.name == "test_guides_check.py":
            continue
        text = (tree.root / f).read_text(errors="replace")
        for m in CITATION.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            guide = cited_guide(tree, m.group("guide"))
            if guide is None:
                faults.append(f"{path}:{line}: cites `{m.group('guide')}`, a guide the tree does not hold")
                continue
            body = (tree.root / guide).read_text()
            if m.group("rule") is not None and int(m.group("rule")) not in rule_numbers(body):
                faults.append(f"{path}:{line}: cites rule {m.group('rule')} of `{guide}`, which has "
                              f"no rule of that number: cite the test that holds it")
            heading = m.group("heading") or m.group("quoted")
            if heading is not None:
                held = {h.group(1).strip() for h in (HEADING.match(x) for x in body.splitlines()) if h}
                if heading.lstrip("#").strip() not in held:
                    faults.append(f"{path}:{line}: cites `{heading.strip()}` of `{guide}`, which has "
                                  f"no such heading: cite the test that holds it")
    return faults


def run(root, elsewhere=None):
    """Every fault of every guide under `root`, as `path:line: message`; `elsewhere` the
    spans no guide's fact is (`ELSEWHERE` by default), each of which a guide must still name."""
    elsewhere = ELSEWHERE if elsewhere is None else elsewhere
    tree = Tree(root)
    faults, used = [], set()
    for guide in tree.guides():
        found = check_guide(tree, guide, used, elsewhere)
        faults.extend(f"{guide.as_posix()}:{number}: {message}" for number, message in found)
    faults.extend(form_faults(tree))
    faults.extend(citation_faults(tree))
    for span in sorted(set(elsewhere) - used):
        faults.append(f"guides_check.py: ELSEWHERE lists `{span}`, which no guide names: remove it")
    return faults


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--check", action="store_true",
                        help="exit 1 on a fault (the script writes nothing in either form)")
    parser.add_argument("--root", default=str(ROOT), help="the tree to read (the repository)")
    args = parser.parse_args(argv)
    faults = run(Path(args.root))
    for fault in faults:
        print(fault)
    if faults:
        print(f"{len(faults)} fact(s) a guide states that the tree does not hold", file=sys.stderr)
        return 1
    print("every file and item the guides name is in the tree, and no guide's table states a file's line count")
    return 0


if __name__ == "__main__":
    sys.exit(main())

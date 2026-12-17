#!/usr/bin/env python3
"""The public text a change adds: its added lines, its commit messages and its body (#1187).

A change is read against a base: the lines the working tree adds to the base's files (a file
git does not track yet read whole), the message of every commit of a range that is not a merge,
and a pull request's body when a file holding it is named. Each is refused, naming its place
and its rule, when it holds:

1. `dash`: a long dash (U+2014) or an en dash (U+2013), outside the folders of `RECORDED`,
   whose files are bytes recorded from outside this tree and kept byte for byte (a recorded
   text is never edited to pass a check), and outside the tail of a test file that a recorder
   writes after its marker (`RECORDED_TAIL`);
2. `closing-keyword`: a closing keyword (`close`, `fix`, `resolve` in any of their forms,
   whatever word stands before it, a negation too) before an issue or pull request number
   (`#12`, `owner/repo#12`, or the address of an issue or a pull request), as GitHub reads one.
   A quoted example is the one place it may stand: inside a code span (backticks), where
   GitHub reads no reference;
3. `dependent`: the name of a dependent, outside `docs/DEPENDENTS.md` and
   `docs/dependents.lock`, the two files the names are read from (`dependent_names`), in
   either of Rust's spellings of a crate's name (`some-crate` and `some_crate`).

Each rule reaches what it protects. The closing-keyword rule keeps this repository's issues
from being closed by a merge, so it reads every body and message that can land, a bot's too.
The dash rule and the dependent rule hold the text this project writes, so under `--bot` they
read no body and no message: the event says that a bot account opened the pull request (its
opener's account type, never a guess from the text), and that account wrote both.

A commit message's last line is no rule here: the landing commit's check
(`landing_commit.py`) holds it on the one commit of each group of the merge queue, the only way
a commit reaches `main`, and a pull request's own commits are rewritten into that commit.

A line the change does not add is not read: a line already on the base is not the change's
to mend.

Usage: public_text.py check --base <commit> [--messages <range>] [--body <file>] [--bot] [--root <dir>]
Run by the `public text` step of `ci.yml`'s `lint` job and the gate `public-text` of
`tools/gates/run`; held by `test_public_text.py`.
"""

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

DEPENDENTS_MD = "docs/DEPENDENTS.md"
DEPENDENTS_LOCK = "docs/dependents.lock"
NAME_SOURCES = (DEPENDENTS_MD, DEPENDENTS_LOCK)

# The folders whose files are bytes recorded from outside this tree, each with the line of the
# tree that says so; the dash rule alone does not read a line added under them.
RECORDED = (
    ("tests/vectors/", "the vectors shared byte for byte with the other SDKs (`CLAUDE.md`, rule 3)"),
    ("tests/transaction/vectors/", "vectors taken from the TypeScript or Go SDK (`tests/CLAUDE.md`, rule 7)"),
    ("tests/fixtures/", "the recorded fixtures, read byte for byte (`.gitattributes`)"),
    ("tests/chain_vectors/", "the testnet header vector and the node's rows, read byte for byte (`.gitattributes`)"),
    ("tests/data/", "the recorded chain headers and tool outputs, read byte for byte (`.gitattributes`)"),
    ("src/compat/bip39/wordlists/", "the BIP-39 wordlists, each file's sha256 pinned (`.gitattributes`)"),
    ("fuzz/corpus/", "the seed corpus `fuzz/corpus-gen/` writes byte for byte on a rerun, never "
                     "edited by hand (`fuzz/fuzz_targets/CLAUDE.md`, rule 3; `.gitattributes`)"),
)

# A recorder of the reference's answers rewrites a test file under `tests/` from this marker's
# line to its end (`tests/support/http_json_result_values_408.mjs` writes `// BEGIN RECORDED
# #<issue>` and the recording after it); the dash rule alone does not read a line of that tail.
RECORDED_TAIL = re.compile(r"^// BEGIN RECORDED #[0-9]+$")

DASHES = re.compile("[\u2013\u2014]")
# GitHub's closing keywords, an optional colon, then a reference to an issue or pull request
CLOSING = re.compile(
    r"(?<![A-Za-z0-9_])(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s*:?\s+"
    r"(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#[0-9]+"
    r"|(?<![A-Za-z0-9_])(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s*:?\s+"
    r"https?://github\.com/[^/\s]+/[^/\s]+/(?:issues|pull)/[0-9]+",
    re.IGNORECASE,
)
CODE_SPAN = re.compile(r"(`+)(?:(?!\1).)+?\1")
# a dependent's name: letters, digits and hyphens
NAME = r"[a-z0-9]+(?:-[a-z0-9]+)*"
# the boundary of a name inside a line: no letter, digit, `_` or `-` beside it
EDGE = "A-Za-z0-9_-"


def git(root, *args):
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True,
                          check=True, encoding="utf-8", errors="replace").stdout


def own_name(root):
    """The crate's own name, which is no dependent's."""
    try:
        text = (Path(root) / "Cargo.toml").read_text(encoding="utf-8")
    except OSError:
        return None
    found = re.search(r'^\[package\][^\[]*?^name\s*=\s*"([^"]+)"', text, re.MULTILINE | re.DOTALL)
    return found.group(1) if found else None


# The tables of `docs/DEPENDENTS.md` whose first column names a dependent in each row, by the
# first cell of their header: the crates on crates.io that ask for this one, the pin table of
# the Rust consumers and the private app trees.
NAMING_TABLES = ("Crate on crates.io", "Consumer and remote manifest", "App and remote revision")


def dependent_names(root):
    """The dependents' names, read from the two files that name them.

    From `docs/dependents.lock`: each consumer's `id` and the name of its `repository`.
    From `docs/DEPENDENTS.md`: the name each row of a table of `NAMING_TABLES` opens with (a
    link's text, a private tree's by its path, `~/bsv/<name>`) and the name of the GitHub
    repository its first cell links to. The crate's own name is not one."""
    names = set()
    root = Path(root)
    lock = root / DEPENDENTS_LOCK
    if lock.exists():
        for key, value in re.findall(r'^(id|repository)\s*=\s*"([^"]+)"', lock.read_text(encoding="utf-8"),
                                     re.MULTILINE):
            names.add(value.rsplit("/", 1)[-1] if key == "repository" else value)
    doc = root / DEPENDENTS_MD
    if doc.exists():
        text = doc.read_text(encoding="utf-8")
        naming = False
        previous = ""
        for line in text.splitlines():
            if not line.startswith("|"):
                naming = False
                previous = ""
                continue
            first = line.split("|")[1].strip()
            if re.fullmatch(r"\|[\s|:-]*", line):
                naming = previous.startswith(NAMING_TABLES)
                continue
            previous = first
            if naming:
                found = re.match(r"\[?`?(?:~/bsv/)?(" + NAME + r")", first, re.IGNORECASE)
                if found:
                    names.add(found.group(1))
                names.update(re.findall(r"\]\(https://github\.com/[^/)\s]+/(" + NAME + r")[/)]", first,
                                        re.IGNORECASE))
    names = {name.lower() for name in names if re.fullmatch(NAME, name, re.IGNORECASE)}
    names.discard((own_name(root) or "").lower())
    return names


def recorded(path):
    """Whether a path lies in a folder of `RECORDED`."""
    return any(path.startswith(folder) for folder, _ in RECORDED)


def recorded_tail_start(root, path):
    """The number of the line that opens a recorder's tail in a test file under `tests/`, or
    None: the working tree's file read whole."""
    if not path.startswith("tests/"):
        return None
    try:
        text = (Path(root) / path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    for number, line in enumerate(text.splitlines(), start=1):
        if RECORDED_TAIL.match(line):
            return number
    return None


def name_pattern(names):
    """The names, each in both of Rust's spellings of a crate's name: a hyphen of the name read
    as a hyphen or an underscore (`some-crate`, `some_crate`), inside the boundary `EDGE`."""
    if not names:
        return None
    words = "|".join(re.escape(name).replace(r"\-", "[-_]")
                     for name in sorted(names, key=len, reverse=True))
    return re.compile(rf"(?<![{EDGE}])(?:{words})(?![{EDGE}])", re.IGNORECASE)


def refusals_of_line(text, names, read_names=True, read_dashes=True):
    """The rules one line of text breaks: a list of (rule, what)."""
    out = []
    dash = DASHES.search(text) if read_dashes else None
    if dash:
        out.append(("dash", f"U+{ord(dash.group(0)):04X}"))
    closing = CLOSING.search(CODE_SPAN.sub("", text))
    if closing:
        out.append(("closing-keyword", closing.group(0)))
    if read_names and names is not None:
        found = names.search(text)
        if found:
            out.append(("dependent", found.group(0)))
    return out


def added_lines(root, base):
    """(path, line number, text) of each line the working tree adds to `base`, and each line of
    a file git does not track yet."""
    diff = git(root, "diff", "--no-color", "--no-ext-diff", "--no-renames", "--unified=0", base, "--")
    path = None
    number = 0
    header = False
    for line in diff.split("\n"):
        if line.startswith("diff --git "):
            header = True
            path = None
            continue
        if header and line.startswith("+++ "):
            target = line[4:]
            path = target[2:] if target.startswith("b/") else None
            continue
        if line.startswith("@@ "):
            header = False
            found = re.match(r"@@ -\S+ \+([0-9]+)(?:,[0-9]+)? @@", line)
            number = int(found.group(1)) if found else 0
            continue
        if path and not header and line.startswith("+"):
            yield path, number, line[1:]
            number += 1
    others = git(root, "ls-files", "--others", "--exclude-standard", "-z").split("\0")
    for other in sorted(item for item in others if item):
        try:
            text = (Path(root) / other).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            yield other, number, line


def commit_messages(root, revisions):
    """(sha, message) of each commit of the range that is not a merge, oldest first."""
    shas = git(root, "rev-list", "--no-merges", "--reverse", revisions, "--").split()
    for sha in shas:
        yield sha, git(root, "log", "-1", "--format=%B", sha).rstrip("\n")


def check(root, base, messages=None, body=None, bot=False):
    """Every refusal of the change: a list of `place: rule: what` lines. `bot`: the event says a
    bot account wrote the body and the messages, which the closing-keyword rule alone reads."""
    names = name_pattern(dependent_names(root))
    out = []
    tails = {}
    for path, number, text in added_lines(root, base):
        if path not in tails:
            tails[path] = recorded_tail_start(root, path)
        tail = tails[path]
        in_tail = tail is not None and number > tail
        for rule, what in refusals_of_line(text, names, read_names=path not in NAME_SOURCES,
                                           read_dashes=not (recorded(path) or in_tail)):
            out.append((rule, f"{path}:{number}: {rule}: {what}"))
    if messages:
        for sha, message in commit_messages(root, messages):
            for number, text in enumerate(message.split("\n"), start=1):
                for rule, what in refusals_of_line(text, names, read_names=not bot, read_dashes=not bot):
                    out.append((rule, f"commit {sha[:12]} message line {number}: {rule}: {what}"))
    if body is not None:
        with open(body, encoding="utf-8") as handle:
            for number, text in enumerate(handle.read().splitlines(), start=1):
                for rule, what in refusals_of_line(text, names, read_names=not bot, read_dashes=not bot):
                    out.append((rule, f"{body}:{number}: {rule}: {what}"))
    return out


RULES = ("dash", "closing-keyword", "dependent")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("check")
    run.add_argument("--base", required=True, help="the commit the added lines are read against")
    run.add_argument("--messages", help="the range of commits whose messages are read (`a..b`)")
    run.add_argument("--body", help="a file holding the pull request's body")
    run.add_argument("--bot", action="store_true",
                     help="the event says a bot account opened the pull request: its body and "
                          "messages are read by the closing-keyword rule alone")
    run.add_argument("--root", default=".")
    args = parser.parse_args(argv)
    root = os.path.abspath(args.root)
    found = check(root, args.base, args.messages, args.body, args.bot)
    for _, line in found:
        print(f"::error::public text: {line}")
    counts = ", ".join(f"{rule} {sum(1 for r, _ in found if r == rule)}" for rule in RULES)
    print(f"public text: {len(found)} refusal(s) ({counts})")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())

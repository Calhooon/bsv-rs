#!/usr/bin/env python3
"""The sites of the library that index or slice under an allowance of
`clippy::indexing_slicing` are the sites the lists under `tests/indexing_allowed/` name, and
no others (#1335).

A file that denies the lint (`#![cfg_attr(not(test), deny(clippy::indexing_slicing))]`, its
own or a parent module's) is refused by the Clippy step wherever it indexes or slices, except
under an allowance of the lint. The compiler finds those allowed sites here, never a reading
of the sources. Clippy is run on the library twice for each feature set below,

    cargo clippy --lib <features> --message-format=json -- \
        --cap-lints warn --force-warn clippy::indexing_slicing
    cargo clippy --lib <features> --message-format=json -- \
        --cap-lints warn -W clippy::indexing_slicing

A forced lint is reported at every site, whatever lowers it there and however that is spelt
(`allow`, `expect`, either inside `cfg_attr`, a group that holds the lint, on an item, a
statement, a module or a whole file, on one line or several, written by a macro of this
crate). The same lint at `warn` is reported at every site that no attribute of the sources
lowers. The sites the forced run names and the other does not are the sites under an
allowance: no source file is read to decide whether the lint is denied there, so a file that
takes the denial from its parent module, or spells it another way, is judged as one that
carries the line. `--cap-lints warn` keeps a denied site a warning the run reports, never an
error that stops it. The feature sets are every feature (`--all-features`) and every module
with no opt-in feature (`--no-default-features --features full`); the second compiles the
code that stands only while an opt-in feature is off (`http`, `websocket`, `wasm`,
`tracing`, the unstable flags). A diagnostic is the library target's alone, a site being its
primary spans, start and end, with the macro calls each was expanded through, and its
message (an index chained on another, `a[i][j]`, is two sites of one start; an index in the
body of a macro of this crate is a site for each expansion of it, since every expansion
reports the body's one span and differs by its call alone), filed under the file and line
of the primary span that sorts lowest, which for an index in a macro's body is the body's;
a site both feature sets name is one site.

Code under `#[cfg(not(clippy))]` is in every build and in no Clippy run, and a
`cfg_attr(clippy, ..)` can swap a path or an item the same way: no run names an index
there. The compiler has no lint or flag that refuses such a `cfg` (`clippy` is a name
`--check-cfg` knows, and Clippy's driver sets it on every run), so `--check` refuses one by
a search of the text of every `.rs` file under `src/`, and that is what it is, a search and
not the compiler's reading: the word `clippy` followed by `)`, `,` or `=>`, as a `cfg`
predicate ends and a lint's path (`clippy::..`) does not. A comment or a string that writes
the word so is refused too, and is reworded.

The lists are one file a module, `tests/indexing_allowed/<module>.txt` (`<module>` the folder
under `src/`, `root` for a file of `src/` itself), so two changes that each allow the lint in
a module of their own share no line. A line is an entry, `file | item | sites | reason`: the
file, the function, const, static or macro the sites are written in (never a line number,
which the next edit above it moves; a macro as `name!`), how many sites it holds, and the
reason in words; a line that opens with `#` is a comment.

    python3 -B .github/scripts/indexing_allowed.py --check   # run Clippy, then judge
    python3 -B .github/scripts/indexing_allowed.py --write   # run Clippy, then write the lists
    ... --run FORCED WARNED                                  # read a pair of runs' JSON messages

`--run` is given once a feature set, and no Clippy is run then. `--check` refuses, each by
name: sites under an allowance that no entry names or whose count differs from the entry's
(an allowance someone added), an entry whose item holds no site (a stale entry), an entry
with no reason, an entry written twice, an entry in another module's list and a source that
names `clippy` as a `cfg` does. `--write` writes the list of every module that has a site or
a list: each entry's reason is the `reason = "..."` of the nearest allowance above its site
in the source, or the reason the list already gives the item, or empty, which `--check`
then refuses until a person writes it. Exit 0 pass, 1 refused, 2 a run, a list or a source
it cannot read: a run cut short, a build that failed, a forced run that names no site at all
and a pair of runs that are not of one tree are each no run, and never a pass.

What it proves: every site that an attribute of the sources lowers the lint at, in the code
the feature sets compile on the host, is counted by an entry with a reason, and every entry
counts sites that exist. What it does NOT prove: that a reason is true (a reviewer reads
it); a site in code neither feature set compiles on the host (another target's `cfg`; a
profile's, as `not(debug_assertions)`; a module feature turned off; an opt-in feature on
while another is off; the unit tests, where the lint is not denied either); a site in the
expansion of another crate's macro, which no lint reports; an index whose base is an
`ident` fragment of a macro of this crate (`$b[0]` under `$b:ident`), which Clippy reports
at no level, forced or denied (an `expr` or a `tt` fragment's is reported); the indexes a
repetition in a macro's body writes, which the compiler reports as one site for an
expansion, their span and their call being one; a site that takes the place of another
under the same item name of a file, the count unchanged (two functions of one name in a
file share an entry); code kept from a Clippy run by other means than the word the search
reads (a `cfg` the build script sets when it reads a Clippy run's environment; the word
with a comment before what ends it); that a file denies the lint (the modules' own tests
hold that). The item is named by the nearest line above the site, indented less than it,
that opens a `fn`, a `const`, a `static` or a `macro_rules!`: a name for a reader, and the
judgement does not rest on it, since every site is counted under some name of its file.
"""

from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
LINT = "clippy::indexing_slicing"
# The denial, as a file writes it: `--write` reads past it when it looks for a reason.
ATTRIBUTE = "#![cfg_attr(not(test), deny(clippy::indexing_slicing))]"
LISTS = "tests/indexing_allowed"
# What the runs compile: every feature, and every module with no opt-in feature.
FEATURE_SETS = (("--all-features",), ("--no-default-features", "--features", "full"))
FORCED = ("--force-warn", LINT)  # every site, whatever lowers the lint there
WARNED = ("-W", LINT)  # the sites no attribute of the sources lowers
ITEM = re.compile(
    r"""^\s*(?:pub(?:\([^)]*\))?\s+)?
        (?:(?:(?:default|const|async|unsafe|extern\s+"[^"]*")\s+)*fn\s+(?P<fn>[A-Za-z_]\w*)
          |(?:const|static)\s+(?:mut\s+)?(?P<value>[A-Za-z_]\w*)\s*:
          |(?P<macro>macro_rules!\s+[A-Za-z_]\w*))""",
    re.VERBOSE,
)
REASON = re.compile(r'reason\s*=\s*"((?:[^"\\]|\\.)*)"')
# `clippy` as a `cfg` predicate ends: a lint's path goes on with `::` and is not read.
CLIPPY_CFG = re.compile(r"\bclippy\s*(?:\)|,|=>)")

Sites = collections.Counter  # (file, item) -> the number of sites
Entries = dict  # (file, item) -> (sites, reason, the list's path)


class Unreadable(Exception):
    """A run or a list that cannot be read."""


def command(features: tuple[str, ...], level: tuple[str, ...]) -> list[str]:
    """The Clippy run of the library under `features` with the lint at `level`."""
    return ["cargo", "clippy", "--lib", *features, "--message-format=json", "--",
            "--cap-lints", "warn", *level]


def run_clippy(root: Path, line: list[str]) -> list[str]:
    """The JSON messages of the Clippy run `line` on the tree at `root`.

    Raises `Unreadable` when cargo cannot be started or exits with a failure."""
    try:
        done = subprocess.run(line, cwd=root, capture_output=True, text=True, check=False)
    except OSError as error:
        raise Unreadable(f"cannot run {' '.join(line)}: {error}") from error
    if done.returncode != 0:
        tail = "\n".join(done.stderr.splitlines()[-20:])
        raise Unreadable(f"{' '.join(line)} exited {done.returncode}:\n{tail}")
    return done.stdout.splitlines()


def placed(span: dict | None) -> tuple:
    """Where a span stands: its file, start and end, then those of each macro call it was
    expanded through, outward (`expansion.span`). Every expansion of a macro of this crate
    reports the one span of the macro's body: without the calls a further expansion adds no
    site, and an expansion that nothing lowers hides one under an allowance."""
    found: tuple = ()
    while isinstance(span, dict):
        found += (span.get("file_name", ""), span.get("line_start", 0),
                  span.get("column_start", 0), span.get("line_end", 0),
                  span.get("column_end", 0))
        span = (span.get("expansion") or {}).get("span")
    return found


def reported(messages: list[str], source: str) -> dict[tuple, tuple[str, int]]:
    """Each distinct diagnostic of the lint in the library, by its primary spans (start and
    end, with the macro calls each was expanded through) and its message, with the file and
    line it is filed under.

    Raises `Unreadable` on a line that is no JSON message, a diagnostic with no primary span,
    and a run that did not check the library to its end (no artifact of the library target,
    or no `build-finished` that succeeded): such a run names no site and must not pass."""
    distinct: dict[tuple, tuple[str, int]] = {}
    checked = finished = False
    for number, line in enumerate(messages, 1):
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except ValueError as error:
            raise Unreadable(f"{source}:{number}: not a JSON message: {error}") from error
        if not isinstance(message, dict):
            continue
        if message.get("reason") == "build-finished":
            finished = message.get("success") is True
        target = message.get("target") or {}
        if target.get("name") != "bsv_rs" or "lib" not in (target.get("kind") or []):
            continue
        if message.get("reason") == "compiler-artifact":
            checked = True
        if message.get("reason") != "compiler-message":
            continue
        diagnostic = message.get("message") or {}
        code = (diagnostic.get("code") or {}).get("code")
        if code != LINT:
            continue
        spans = sorted(
            placed(span) for span in diagnostic.get("spans") or [] if span.get("is_primary")
        )
        if not spans:
            raise Unreadable(f"{source}:{number}: a {code} diagnostic with no primary span")
        distinct.setdefault((tuple(spans), diagnostic.get("message")), spans[0][:2])
    if not (checked and finished):
        raise Unreadable(f"{source}: the run did not check the library to its end")
    return distinct


def allowed_sites(pairs: list[tuple[list[str], str, list[str], str]]) -> list[tuple[str, int]]:
    """The file and line of each site under an allowance, sorted: of each pair of runs (the
    forced one's messages and name, then the other's), the sites the forced run names and the
    other does not; the pairs' sites together, each once.

    Raises `Unreadable` as `reported` does, and on a forced run that names no site at all
    (the lint was not forced: the library indexes) and on a site the other run names and the
    forced one does not (the two are not runs of one tree)."""
    allowed: dict[tuple, tuple[str, int]] = {}
    for forced_messages, forced_name, warned_messages, warned_name in pairs:
        forced = reported(forced_messages, forced_name)
        warned = reported(warned_messages, warned_name)
        if not forced:
            raise Unreadable(f"{forced_name}: the run names no site of {LINT}: it was not forced")
        if warned.keys() - forced.keys():
            raise Unreadable(f"{warned_name}: names a site that {forced_name} does not: "
                             "the two are not runs of one tree")
        allowed.update({key: site for key, site in forced.items() if key not in warned})
    return sorted(allowed.values())


def item_of(lines: list[str], line: int) -> str:
    """The name of the `fn`, `const`, `static` or `macro_rules!` the 1-based `line` stands in
    (a macro's as `name!`): the line's own when it opens one, else the nearest above it that
    is indented less; `(file)` when none."""
    if not 1 <= line <= len(lines):
        return "(file)"
    indent = len(lines[line - 1]) - len(lines[line - 1].lstrip())
    for at in range(line - 1, -1, -1):
        found = ITEM.match(lines[at])
        if found and (at == line - 1 or len(lines[at]) - len(lines[at].lstrip()) < indent):
            if found.group("macro"):
                return found.group("macro").split()[-1] + "!"
            return found.group("fn") or found.group("value")
    return "(file)"


def reason_at(lines: list[str], line: int) -> str:
    """The `reason = "..."` of the nearest attribute above the 1-based `line` that names the
    lint and is not the denial, read to the line that closes that attribute and no further
    (another lint's reason below it is not this one's); empty when there is none. Read for
    `--write` alone."""
    line = min(line, len(lines))
    for at in range(line - 1, -1, -1):
        if "indexing_slicing" in lines[at] and lines[at].strip() != ATTRIBUTE:
            closes = next((n for n in range(at, line) if lines[n].rstrip().endswith(")]")), line - 1)
            found = REASON.search("\n".join(lines[at:closes + 1]))
            return found.group(1) if found else ""
    return ""


def located(root: Path, sites: list[tuple[str, int]]) -> tuple[Sites, dict[tuple[str, str], str]]:
    """The sites counted by file and item, and each item's reason as the source gives it
    (the reasons of an item's sites, each once, joined by `; `)."""
    counted: Sites = collections.Counter()
    reasons: dict[tuple[str, str], list[str]] = {}
    texts: dict[str, list[str]] = {}
    for path, line in sites:
        if path not in texts:
            texts[path] = (root / path).read_text(encoding="utf-8").splitlines()
        key = (path, item_of(texts[path], line))
        counted[key] += 1
        reason = reason_at(texts[path], line)
        if reason and reason not in reasons.setdefault(key, []):
            reasons[key].append(reason)
    return counted, {key: "; ".join(found) for key, found in reasons.items()}


def module_of(path: str) -> str:
    """The list a file's entries belong to: its folder under `src/`, `root` for `src/` itself."""
    parts = path.split("/")
    return parts[1] if len(parts) > 2 else "root"


def read_lists(root: Path) -> tuple[Entries, list[str]]:
    """Every entry of the lists, and the refusals a list earns by itself: an entry written
    twice, one with no reason, one whose count is below one, one in another module's list.

    Raises `Unreadable` on a line that is not `file | item | sites | reason`."""
    entries: Entries = {}
    refusals = []
    for path in sorted((root / LISTS).glob("*.txt")):
        name = path.relative_to(root).as_posix()
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                continue
            fields = [field.strip() for field in line.split("|", 3)]
            if len(fields) != 4 or not fields[0] or not fields[1] or not fields[2].isdigit():
                raise Unreadable(f"{name}:{number}: not `file | item | sites | reason`")
            key, count, reason = (fields[0], fields[1]), int(fields[2]), fields[3]
            where = f"{name}:{number}: {key[0]}, {key[1]}"
            if key in entries:
                refusals.append(f"{where}: an entry written twice")
                continue
            entries[key] = (count, reason, name)
            if count < 1:
                refusals.append(f"{where}: an entry that counts no site")
            if not reason:
                refusals.append(f"{where}: an entry with no reason")
            if path.stem != module_of(key[0]):
                refusals.append(f"{where}: belongs in {LISTS}/{module_of(key[0])}.txt")
    return entries, refusals


def clippy_cfgs(root: Path) -> list[str]:
    """The refusals of the sources: each place a `.rs` file under `src/` writes `clippy` as
    a `cfg` predicate ends (`CLIPPY_CFG`). A search of the text, not the compiler's reading:
    code such a `cfg` keeps from a Clippy run is built and no run names an index there."""
    refusals = []
    for path in sorted((root / "src").rglob("*.rs")):
        text = path.read_text(encoding="utf-8")
        for found in CLIPPY_CFG.finditer(text):
            line = text.count("\n", 0, found.start()) + 1
            refusals.append(
                f"{path.relative_to(root).as_posix()}:{line}: names `clippy` as a `cfg` does: "
                "code a `cfg` keeps from a Clippy run is built and never linted, so no run "
                "names an index there (a search of the text: a comment that writes the word "
                "so is reworded)"
            )
    return refusals


def judge(sites: Sites, entries: Entries) -> list[str]:
    """The refusals of the sites against the entries: both ways, and count by count."""
    refusals = []
    for key in sorted(set(sites) | set(entries)):
        path, item = key
        found = sites.get(key, 0)
        if key not in entries:
            refusals.append(
                f"{path}, {item}: {found} site(s) index or slice under an allowance of {LINT} "
                f"and no entry of {LISTS}/{module_of(path)}.txt names them"
            )
            continue
        count, _, name = entries[key]
        if not found:
            refusals.append(f"{name}: {path}, {item}: a stale entry, no site stands there")
        elif found != count:
            refusals.append(f"{name}: {path}, {item}: the entry counts {count} site(s), "
                            f"the run finds {found}")
    return refusals


def write_lists(root: Path, sites: Sites, reasons: dict[tuple[str, str], str]) -> list[str]:
    """Write the list of every module that has a site or a list; the paths written.

    A reason the lists already give an item is kept where the source gives none; lists that
    cannot be read give none, and are written anew. Raises `OSError` on a list it cannot
    write."""
    try:
        kept = {key: reason for key, (_, reason, _) in read_lists(root)[0].items()}
    except Unreadable:
        kept = {}
    modules = {module_of(path) for path, _ in sites}
    modules |= {path.stem for path in (root / LISTS).glob("*.txt")}
    written = []
    (root / LISTS).mkdir(parents=True, exist_ok=True)
    for module in sorted(modules):
        where = "src/" if module == "root" else f"src/{module}/"
        text = (
            f"# The sites of {where} that index or slice under an allowance of\n"
            f"# {LINT} (#1335). Written by\n"
            f"# `python3 -B .github/scripts/indexing_allowed.py --write` and held to the\n"
            f"# compiler's own list of them by its `--check`: file | item | sites | reason\n"
        )
        for key in sorted(key for key in sites if module_of(key[0]) == module):
            reason = reasons.get(key) or kept.get(key, "")
            text += f"{key[0]} | {key[1]} | {sites[key]} | {reason}".rstrip() + "\n"
        (root / LISTS / f"{module}.txt").write_text(text, encoding="utf-8")
        written.append(f"{LISTS}/{module}.txt")
    return written


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    parser.add_argument("--run", nargs=2, action="append", metavar=("FORCED", "WARNED"))
    args = parser.parse_args(argv)
    try:
        pairs = []
        for forced, warned in args.run or []:
            pairs.append((Path(forced).read_text(encoding="utf-8").splitlines(), forced,
                          Path(warned).read_text(encoding="utf-8").splitlines(), warned))
        for features in () if args.run else FEATURE_SETS:
            under = " ".join(features)
            pairs.append((run_clippy(root, command(features, FORCED)), f"the forced run ({under})",
                          run_clippy(root, command(features, WARNED)), f"the run at warn ({under})"))
        sites, reasons = located(root, allowed_sites(pairs))
        if args.write:
            for name in write_lists(root, sites, reasons):
                print(f"indexing allowed: wrote {name}")
            return 0
        entries, refusals = read_lists(root)
        refusals += judge(sites, entries) + clippy_cfgs(root)
    except (OSError, ValueError, Unreadable) as error:
        print(f"indexing allowed: cannot read: {error}", file=sys.stderr)
        return 2
    for refusal in refusals:
        print(f"indexing allowed REFUSED: {refusal}")
    print(f"indexing allowed: {sum(sites.values())} site(s) in {len(sites)} item(s) under "
          f"an allowance, {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}: "
          f"{'FAIL' if refusals else 'PASS'}")
    return 1 if refusals else 0


if __name__ == "__main__":
    sys.exit(main())

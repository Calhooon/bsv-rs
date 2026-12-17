#!/usr/bin/env python3
"""P2, the per-lint cell check: for a base and a head, no (lint, file) cell rises, and the
cells of the lints a pull request declares reach zero in the files it changes.

A cell is the number of distinct diagnostics of one lint in one file. The pedantic and
complexity lints are counted as the ratchet counts them (`tools/ratchet/run --details DIR`
writes the sites: `pedantic_no_allowance.json`, `pedantic_allowed.json` and
`cognitive_complexity_over_25.json`). The check
reads two such directories (or two `clippy-distinct.json` lists in the older census form) and
refuses:

  - a cell of an undeclared lint that is higher at the head than at the base (a fix of one
    lint that raises another, the side effect a total hides: one lint's sites fall while a
    new `collapsible_else_if` appears in another file);
  - a cell of a declared lint that is not zero at the head in a file the change touches
    (the slice is not finished);
  - a declared lint with no site at the base (nothing to prove: a misspelt name).

The rule is one for every declared lint, however its cells are read: in the files the change
touches (`--files`, the list P3 takes; without it, every file) its cells reach zero, in every
other file its cells may not rise, as an undeclared lint's, and what stands there is reported,
not refused. So a slice that rewrites one module group and declares the lint passes while the
other groups still carry it.

A declared lint the ratchet does not count (a restriction lint such as `indexing_slicing`,
outside the pedantic group) is read from a Clippy run instead: `--clippy BASE_RUN HEAD_RUN`
names the JSON messages of `cargo clippy --lib --all-features --message-format=json --
--cap-lints warn -W clippy::LINT` on each tree, and the cells of each declared lint that
neither details input carries are counted from them, a site being the diagnostic's code, its
primary spans and its message, filed under its first primary span's file, as the ratchet keys
its own. Such a run honours the source's allowances (`-W`, never `--force-warn`), so a site
kept with `#[allow(clippy::LINT, reason = "...")]` is no site, and `--cap-lints warn` makes a
site in a file that denies the lint a warning the run reports instead of an error that stops
it. `--outside` prints the declared lints that neither details input carries, on one line,
and judges nothing: the lints a workflow runs Clippy for.

What it proves: the declared lints' sites fell to zero in the files the change touches, and
no lint's sites rose in any file. What it does NOT prove: behaviour (a rewrite that keeps every lint quiet can
still change an answer; the test suite and the mutant listing check P3 judge that), a site
that moved from one line to another inside one file (cells are per file, never per line, so
a line shift is not read as a change), nor an undeclared lint outside the pedantic group and
the complexity bound (a Clippy run's other lints are not read; the CI Clippy step denies the
default-on lints on its own).

Usage:
  proof_lint_cells.py BASE HEAD [--declare LINT[,LINT...]]... [--clippy BASE_RUN HEAD_RUN]
                     [--files FILE...]
  proof_lint_cells.py BASE HEAD [--declare LINT[,LINT...]]... --outside
BASE and HEAD are `--details` directories or `clippy-distinct.json` files. A lint is named
with or without its `clippy::` prefix. Exit 0 pass, 1 refused, 2 an input it cannot read.
"""

import argparse
import collections
import json
import os
import re
import sys

DETAIL_FILES = (
    "pedantic_no_allowance.json",
    "pedantic_allowed.json",
    "cognitive_complexity_over_25.json",
)

# The census form: [code, "\"src/file.rs\":LINE:COL[;...]:\"message\""].
CENSUS_SITE = re.compile(r'^"((?:[^"\\]|\\.)*)":\d+:\d+')


class Unreadable(Exception):
    """An input that is not a details directory or a census list."""


def lint_name(name):
    name = name.strip()
    return name if name.startswith("clippy::") else "clippy::" + name


def read_cells(path):
    """Counter of (lint, file) for one tree."""
    cells = collections.Counter()
    if os.path.isdir(path):
        found = False
        for name in DETAIL_FILES:
            full = os.path.join(path, name)
            if not os.path.exists(full):
                continue
            found = True
            with open(full, encoding="utf-8") as handle:
                sites = json.load(handle)
            if not isinstance(sites, list):
                raise Unreadable(f"{full}: not a list of sites")
            for site in sites:
                if not isinstance(site, dict) or "lint" not in site or "file" not in site:
                    raise Unreadable(f"{full}: a site without its lint and file: {site!r}")
                cells[(site["lint"], site["file"])] += 1
        if not found:
            raise Unreadable(f"{path}: no {' or '.join(DETAIL_FILES)} in it")
        return cells
    with open(path, encoding="utf-8") as handle:
        sites = json.load(handle)
    if not isinstance(sites, list):
        raise Unreadable(f"{path}: not a list")
    for site in sites:
        if not (isinstance(site, list) and len(site) == 2):
            raise Unreadable(f"{path}: a site that is not [code, text]: {site!r}")
        match = CENSUS_SITE.match(site[1])
        if not match:
            raise Unreadable(f"{path}: a site with no file: {site[1]!r}")
        cells[(site[0], match.group(1))] += 1
    return cells


def read_run(path, lints):
    """Counter of (lint, file) for the `lints` among one Clippy run's JSON messages.

    Read as the ratchet reads its own run: the library target's warnings alone, one site per
    distinct code, primary spans and message, filed under the first primary span's file."""
    distinct = {}
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                message = json.loads(line)
            except ValueError as error:
                raise Unreadable(f"{path}:{number}: not a JSON message: {error}") from error
            if not isinstance(message, dict) or message.get("reason") != "compiler-message":
                continue
            target = message.get("target") or {}
            if target.get("name") != "bsv_rs" or "lib" not in (target.get("kind") or []):
                continue
            diagnostic = message.get("message") or {}
            code = (diagnostic.get("code") or {}).get("code")
            if diagnostic.get("level") != "warning" or code not in lints:
                continue
            spans = sorted(
                (span.get("file_name", ""), span.get("line_start", 0), span.get("column_start", 0))
                for span in diagnostic.get("spans") or []
                if span.get("is_primary")
            )
            if not spans:
                raise Unreadable(f"{path}:{number}: a {code} diagnostic with no primary span")
            distinct.setdefault((code, tuple(spans), diagnostic.get("message")), spans[0][0])
    return collections.Counter((code, path) for (code, _, _), path in distinct.items())


def outside(base, head, declared):
    """The declared lints that neither details input carries, in order."""
    carried = {lint for lint, _ in base} | {lint for lint, _ in head}
    return sorted({lint_name(name) for name in declared} - carried)


def judge(base, head, declared, files=None):
    """The refusals, what fell, and the declared lints' sites left outside `files` (every
    file when None), for two cell counters."""
    refusals = []
    standing = collections.Counter()
    declared = {lint_name(name) for name in declared}
    base_lints = {lint for lint, _ in base}
    for lint in sorted(declared - base_lints):
        refusals.append(f"declared {lint} has no site at the base: nothing to prove")
    for (lint, path) in sorted(set(base) | set(head)):
        before, after = base[(lint, path)], head[(lint, path)]
        if lint in declared and (files is None or path in files):
            if after:
                refusals.append(
                    f"declared {lint} still has {after} site(s) in {path} (base {before})"
                )
        elif after > before:
            new = " (a lint the base does not have)" if lint not in base_lints else ""
            refusals.append(f"{lint} rose in {path}: {before} -> {after}{new}")
        elif lint in declared:
            standing[lint] += after
    fell = collections.Counter()
    for (lint, path), before in base.items():
        fell[lint] += max(0, before - head[(lint, path)])
    return refusals, fell, standing


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("base")
    parser.add_argument("head")
    parser.add_argument("--declare", action="append", default=[])
    parser.add_argument("--clippy", nargs=2, metavar=("BASE_RUN", "HEAD_RUN"))
    parser.add_argument("--outside", action="store_true")
    parser.add_argument("--files", nargs="*")
    args = parser.parse_args(argv)
    declared = [name for group in args.declare for name in group.split(",") if name.strip()]
    try:
        base, head = read_cells(args.base), read_cells(args.head)
        restricted = outside(base, head, declared)
        if args.outside:
            print(" ".join(restricted))
            return 0
        if args.clippy and restricted:
            base += read_run(args.clippy[0], set(restricted))
            head += read_run(args.clippy[1], set(restricted))
    except (OSError, ValueError, Unreadable) as error:
        print(f"P2: cannot read: {error}", file=sys.stderr)
        return 2
    files = None if args.files is None else set(args.files)
    refusals, fell, standing = judge(base, head, declared, files)
    print(f"P2: declared {', '.join(sorted(lint_name(d) for d in declared)) or 'none'}")
    for lint, count in sorted(fell.items()):
        if count:
            print(f"P2: {lint} fell by {count}")
    for lint, count in sorted(standing.items()):
        if count:
            print(f"P2: declared {lint} keeps {count} site(s) in files the change does not touch")
    for refusal in refusals:
        print(f"P2 REFUSED: {refusal}")
    print("P2: FAIL" if refusals else "P2: PASS")
    return 1 if refusals else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""P2, the per-lint cell check: for a base and a head, no (lint, file) cell rises, and the
cells of the lints a pull request declares reach zero.

A cell is the number of distinct pedantic or complexity diagnostics of one lint in one file,
as the ratchet counts them (`tools/ratchet/run --details DIR` writes the sites:
`pedantic_warnings.json` and `cognitive_complexity_over_25.json`). The check reads two such
directories (or two `clippy-distinct.json` lists in the older census form) and refuses:

  - a cell of an undeclared lint that is higher at the head than at the base (a fix of one
    lint that raises another, the side effect a total hides: one lint's sites fall while a
    new `collapsible_else_if` appears in another file);
  - a cell of a declared lint that is not zero at the head (the slice is not finished);
  - a declared lint with no site at the base (nothing to prove: a misspelt name).

What it proves: only the declared lints' sites fell to zero, and no other lint's sites rose
in any file. What it does NOT prove: behaviour (a rewrite that keeps every lint quiet can
still change an answer; the test suite and the mutant listing check P3 judge that), a site
that moved from one line to another inside one file (cells are per file, never per line, so
a line shift is not read as a change), nor any lint outside the pedantic group and the
complexity bound (the CI Clippy step denies the default-on lints on its own).

Usage:
  proof_lint_cells.py BASE HEAD [--declare LINT[,LINT...]]...
BASE and HEAD are `--details` directories or `clippy-distinct.json` files. A lint is named
with or without its `clippy::` prefix. Exit 0 pass, 1 refused, 2 an input it cannot read.
"""

import argparse
import collections
import json
import os
import re
import sys

DETAIL_FILES = ("pedantic_warnings.json", "cognitive_complexity_over_25.json")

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


def judge(base, head, declared):
    """The refusals, and a summary of what moved, for two cell counters."""
    refusals = []
    declared = {lint_name(name) for name in declared}
    base_lints = {lint for lint, _ in base}
    for lint in sorted(declared - base_lints):
        refusals.append(f"declared {lint} has no site at the base: nothing to prove")
    for (lint, path) in sorted(set(base) | set(head)):
        before, after = base[(lint, path)], head[(lint, path)]
        if lint in declared:
            if after:
                refusals.append(
                    f"declared {lint} still has {after} site(s) in {path} (base {before})"
                )
        elif after > before:
            new = " (a lint the base does not have)" if lint not in base_lints else ""
            refusals.append(f"{lint} rose in {path}: {before} -> {after}{new}")
    fell = collections.Counter()
    for (lint, path), before in base.items():
        fell[lint] += max(0, before - head[(lint, path)])
    return refusals, fell


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("base")
    parser.add_argument("head")
    parser.add_argument("--declare", action="append", default=[])
    args = parser.parse_args(argv)
    declared = [name for group in args.declare for name in group.split(",") if name.strip()]
    try:
        base, head = read_cells(args.base), read_cells(args.head)
    except (OSError, ValueError, Unreadable) as error:
        print(f"P2: cannot read: {error}", file=sys.stderr)
        return 2
    refusals, fell = judge(base, head, declared)
    print(f"P2: declared {', '.join(sorted(lint_name(d) for d in declared)) or 'none'}")
    for lint, count in sorted(fell.items()):
        if count:
            print(f"P2: {lint} fell by {count}")
    for refusal in refusals:
        print(f"P2 REFUSED: {refusal}")
    print("P2: FAIL" if refusals else "P2: PASS")
    return 1 if refusals else 0


if __name__ == "__main__":
    sys.exit(main())

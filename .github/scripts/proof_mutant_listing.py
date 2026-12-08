#!/usr/bin/env python3
"""P3, the mutant listing check: `cargo mutants --list` of a base and a head, normalized and
compared; every difference is one of the kinds the pull request declares, or the check fails.

Normalized: the `:LINE:COL` after each path is dropped (code above a mutant moves it), and
every lifetime name but `'static` is dropped with the angle brackets it leaves empty (a
lifetime elided or renamed is the same function; a reference's lifetime goes with the space
after it, so `&'a str` reads `&str`), and the `_` separators of a number literal are dropped
(`0xffff_ffff` is the value `0xffffffff`). No substitution touches an operator (`&`, `&&` and
`&=` among them) or the ` in ` before a mutant's function. The listings are then compared as
multisets of lines. A line only at the base is a mutant that VANISHED; a line only at the
head is one that APPEARED. Each is explained by a declared kind, else refused:

  delete-not          a vanished `delete ! in F` (a negation folded into a swapped branch)
  delete-match-arm    a vanished `delete match arm ... in F` (a match rewritten as if/else
                      or `let ... else`)
  swap-eq-ne          a vanished `replace != with == in F` paired with an appeared
                      `replace == with != in F` in the same file and function, either way
  moved-to-helper     a vanished mutant `M in F` paired with an appeared `M in G`, G a
                      function the base listing does not have (a body cut into helpers)
  new-function        an appeared mutant of a function the base listing does not have (a
                      helper's own return-value mutants)

With `--files`, each explained difference must also sit in one of those files (the files the
pull request touches); a difference in any other file is refused whatever its kind.

What it proves: no function body changed in a way cargo-mutants can see, beyond the declared
kinds; a rewrite that moves a comparison into a macro (where cargo-mutants makes no mutant)
is caught as vanished mutants. What it does NOT prove: the meaning of a rewritten expression
(the listing of `a.map(f).unwrap_or(d)` and of `a.map_or(d, f)` is the same, and would be for
a wrong rewrite of either), that the tests kill any mutant (only a mutation run says that),
nor anything about a mutant cargo-mutants does not make (a reordered pair of checks); nor
that a function `new-function` or `moved-to-helper` reads as new is new (a function the base
defines with no mutant in its listing is read as one).

Usage:
  proof_mutant_listing.py BASE HEAD [--declare KIND[,KIND...]]... [--files PATH...]
BASE and HEAD are files holding `cargo mutants --list` output. Exit 0 pass, 1 refused,
2 an input it cannot read.
"""

import argparse
import collections
import re
import sys

KINDS = ("delete-not", "delete-match-arm", "swap-eq-ne", "moved-to-helper", "new-function")

LINE = re.compile(r"^(?P<path>[^\s:]+\.rs):\d+:\d+: (?P<text>.+)$")
# A lifetime, never a char literal (`b'Z'`): the name is whole and no quote closes it.
_LIFETIME_NAME = r"'(?!static\b)[A-Za-z_][A-Za-z0-9_]*(?![A-Za-z0-9_'])"
# A reference's lifetime and the space after it: `&'a str` and `&str` are one type.
REFERENCE_LIFETIME = re.compile(r"&" + _LIFETIME_NAME + r"\s*")
LIFETIME = re.compile(_LIFETIME_NAME + r"(?:\s*,\s*)?")
# A number literal: a word that opens with a digit, never an identifier holding digits.
NUMBER = re.compile(r"\b(?:0[xXoObB][0-9A-Fa-f_]+|[0-9][0-9_]*)")
# A function-level mutant: `replace F -> T with V` or `replace F with V`, no ` in `.
WHOLE_FUNCTION = re.compile(r"^replace (?P<function>.+?)(?: -> .+)? with .+$")


class Unreadable(Exception):
    """A listing line this check cannot read."""


def normalize_text(text):
    text = REFERENCE_LIFETIME.sub("&", text)
    text = LIFETIME.sub("", text)
    text = re.sub(r",\s*>", ">", text)
    text = text.replace("<>", "")
    text = NUMBER.sub(lambda number: number.group(0).replace("_", ""), text)
    return re.sub(r"\s+", " ", text).strip()


def read_listing(text, origin="listing"):
    """Counter of (path, normalized mutation text)."""
    lines = collections.Counter()
    for number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        match = LINE.match(raw.strip())
        if not match:
            raise Unreadable(f"{origin}:{number}: not a listing line: {raw!r}")
        lines[(match.group("path"), normalize_text(match.group("text")))] += 1
    return lines


def split_function(text):
    """(mutation, function) of `MUTATION in FUNCTION` or of a function-level `replace F ...`."""
    # The function is what follows the LAST " in " whose left side is a whole mutation; a
    # function name itself never holds " in ".
    index = text.rfind(" in ")
    if index >= 0:
        return text[:index], text[index + 4 :]
    whole = WHOLE_FUNCTION.match(text)
    return text, (whole.group("function") if whole else None)


def functions_of(listing):
    return {(path, split_function(text)[1]) for path, text in listing}


def judge(base, head, declared, files=None):
    """Refusals, and the explained differences, for two normalized listings."""
    unknown = sorted(set(declared) - set(KINDS))
    if unknown:
        return [f"unknown kind(s): {', '.join(unknown)} (known: {', '.join(KINDS)})"], []
    vanished = list((base - head).elements())
    appeared = list((head - base).elements())
    base_functions = functions_of(base)
    explained, refusals = [], []

    def in_scope(path):
        return files is None or path in files

    # Pairs first: a vanished and an appeared line that explain each other.
    if "swap-eq-ne" in declared:
        swap = {"replace != with ==": "replace == with !=", "replace == with !=": "replace != with =="}
        for item in list(vanished):
            path, text = item
            mutation, function = split_function(text)
            if mutation not in swap:
                continue
            partner = (path, f"{swap[mutation]} in {function}")
            if partner in appeared and in_scope(path):
                vanished.remove(item)
                appeared.remove(partner)
                explained.append(f"swap-eq-ne: {path}: {mutation} in {function}")
    if "moved-to-helper" in declared:
        for item in list(vanished):
            path, text = item
            mutation, function = split_function(text)
            for other in appeared:
                other_mutation, other_function = split_function(other[1])
                if (
                    other[0] == path
                    and other_mutation == mutation
                    and (path, other_function) not in base_functions
                    and in_scope(path)
                ):
                    vanished.remove(item)
                    appeared.remove(other)
                    explained.append(
                        f"moved-to-helper: {path}: {mutation}: {function} -> {other_function}"
                    )
                    break
    for path, text in vanished:
        mutation, function = split_function(text)
        kind = None
        if mutation == "delete !" and "delete-not" in declared:
            kind = "delete-not"
        elif mutation.startswith("delete match arm") and "delete-match-arm" in declared:
            kind = "delete-match-arm"
        if kind and in_scope(path):
            explained.append(f"{kind}: {path}: {text}")
        elif kind:
            refusals.append(f"vanished in a file the pull request does not touch: {path}: {text}")
        else:
            refusals.append(f"vanished: {path}: {text}")
    for path, text in appeared:
        _, function = split_function(text)
        if (
            "new-function" in declared
            and (path, function) not in base_functions
            and in_scope(path)
        ):
            explained.append(f"new-function: {path}: {text}")
        else:
            refusals.append(f"appeared: {path}: {text}")
    return refusals, explained


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("base")
    parser.add_argument("head")
    parser.add_argument("--declare", action="append", default=[])
    parser.add_argument("--files", nargs="*")
    args = parser.parse_args(argv)
    declared = [kind.strip() for group in args.declare for kind in group.split(",") if kind.strip()]
    try:
        with open(args.base, encoding="utf-8") as handle:
            base = read_listing(handle.read(), args.base)
        with open(args.head, encoding="utf-8") as handle:
            head = read_listing(handle.read(), args.head)
    except (OSError, Unreadable) as error:
        print(f"P3: cannot read: {error}", file=sys.stderr)
        return 2
    files = set(args.files) if args.files is not None else None
    refusals, explained = judge(base, head, declared, files)
    print(f"P3: declared {', '.join(sorted(declared)) or 'none'}")
    for line in explained:
        print(f"P3 explained: {line}")
    for refusal in refusals:
        print(f"P3 REFUSED: {refusal}")
    print("P3: FAIL" if refusals else "P3: PASS")
    return 1 if refusals else 0


if __name__ == "__main__":
    sys.exit(main())

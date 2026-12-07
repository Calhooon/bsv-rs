#!/usr/bin/env python3
"""Every relative link of `README.md` and the documents under `docs/` resolves (#1341).

A link is read as a Markdown renderer reads one: an inline link or image
(`[text](target)`, `![alt](target)`, the target optionally in `<...>` and followed by a
title) and a reference definition (`[name]: target`). Text inside a fenced code block, an
inline code span or an HTML comment is no link and is not read.

A target is relative when it names no scheme (`https:`, `mailto:`) and is not an anchor
alone (`#section`). Its anchor and query are dropped and its percent escapes decoded; the
rest is read from the document's folder, or from the repository's root when it opens with
`/`, as the repository's pages read it. A relative link resolves when it names a file or a
folder of the repository; one that names nothing, or a place outside the repository, is a
fault. An anchor is not checked against the headings of the page it names.

The script writes nothing: it prints every fault as `<file>:<line>: <target>` and exits 1 if
there is one (`--check`, the form CI runs, reads the same). `test_links_check.py` holds each
rule red on a planted fault and the tree green; CI runs both in the Test Suite's plan step.
"""

import argparse
from pathlib import Path
import re
import sys
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
# The pages read: the README and every Markdown document under `docs/`.
README = "README.md"
DOCS = "docs"

FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
COMMENT = re.compile(r"<!--.*?-->", re.S)
CODE_SPAN = re.compile(r"(`+)(?:(?!\1|\n[ \t]*\n).)+?\1", re.S)
# `[text](` or `![alt](`, the text holding at most one level of nested brackets.
INLINE_OPEN = re.compile(r"!?\[(?:[^\[\]\\]|\\.|\[[^\[\]]*\])*\]\(")
DEFINITION = re.compile(r"^ {0,3}\[[^\]]+\]:[ \t]*(<[^>\n]*>|\S+)", re.M)
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def blank(match):
    """The matched text with every character but a line break made a space, so offsets and
    line numbers stand."""
    return re.sub(r"[^\n]", " ", match.group(0))


def prose(text):
    """The text with its fenced code blocks, HTML comments and code spans blanked."""
    out = []
    fence = None
    for line in text.split("\n"):
        opened = FENCE.match(line)
        if fence is None and opened:
            fence = opened.group(1)
            out.append(" " * len(line))
        elif fence is not None:
            closed = FENCE.match(line)
            if closed and closed.group(1)[0] == fence[0] and len(closed.group(1)) >= len(fence) \
                    and not line.strip()[len(closed.group(1)):]:
                fence = None
            out.append(" " * len(line))
        else:
            out.append(line)
    text = "\n".join(out)
    text = COMMENT.sub(blank, text)
    return CODE_SPAN.sub(blank, text)


def destination(text, at):
    """The target of an inline link whose `(` ends at `at`, or `None` when no target closes."""
    rest = text[at:]
    stripped = rest.lstrip(" \t")
    if stripped.startswith("<"):
        end = stripped.find(">")
        return None if end < 0 or "\n" in stripped[:end] else stripped[1:end]
    depth = 0
    for i, ch in enumerate(stripped):
        if ch in " \t\n" and depth == 0:
            return stripped[:i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                return stripped[:i]
            depth -= 1
    return None


def links(text):
    """Every link target of a page with its line, in order: `(line, target)`."""
    text = prose(text)
    found = []
    for match in INLINE_OPEN.finditer(text):
        target = destination(text, match.end())
        if target is not None:
            found.append((match.start(), target))
    for match in DEFINITION.finditer(text):
        target = match.group(1)
        if target.startswith("<"):
            target = target[1:-1]
        found.append((match.start(1), target))
    found.sort()
    return [(text.count("\n", 0, at) + 1, target) for at, target in found]


def is_relative(target):
    return bool(target) and not target.startswith("#") and not SCHEME.match(target)


def fault(root, page, target):
    """Why a relative target of `page` does not resolve, or `None` when it does."""
    path = unquote(re.split(r"[#?]", target, maxsplit=1)[0])
    if not path:
        return None
    base = root if path.startswith("/") else (root / page).parent
    resolved = (base / path.lstrip("/")).resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        return "names a place outside the repository"
    if not resolved.exists():
        return "names no file or folder"
    return None


def pages(root):
    """The pages read, relative to the root, in order."""
    found = [Path(README)] if (root / README).is_file() else []
    docs = root / DOCS
    if docs.is_dir():
        found += sorted(p.relative_to(root) for p in docs.rglob("*.md") if p.is_file())
    return found


def check_page(root, page, text=None):
    """The faults of one page, each `<file>:<line>: <target>: <why>`."""
    if text is None:
        text = (root / page).read_text(encoding="utf-8")
    faults = []
    for line, target in links(text):
        if not is_relative(target):
            continue
        why = fault(root, page, target)
        if why:
            faults.append(f"{page.as_posix()}:{line}: `{target}` {why}")
    return faults


def run(root=ROOT):
    root = Path(root)
    faults = []
    for page in pages(root):
        faults += check_page(root, page)
    return faults


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="the form CI runs; reads the same")
    parser.parse_args(argv)
    faults = run()
    for line in faults:
        print(line)
    if faults:
        print(f"{len(faults)} relative link(s) of README.md and docs/ do not resolve")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

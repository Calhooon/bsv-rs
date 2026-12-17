#!/usr/bin/env python3
"""The public surface of the crate as a checked-in text, one item a line (#843).

`cargo-semver-checks` has no lint for a parameter, a field or a return whose type
changes: such a change passes the `semver` check green. This script writes every item
the sources declare `pub`, with its whole signature, to `docs/public-surface.txt`, and
`--check` refuses a tree whose sources and snapshot disagree, so a retyped door moves a
checked-in line in the same commit and a reader of the diff sees it.

It reads the sources as text and needs no compiler: the module tree is walked from
`src/lib.rs` through each `mod name;` (a `#[path]` followed), a module declared under
`#[cfg(test)]` and a file opening with `#![cfg(test)]` are left out, comments are
dropped, and no function body is read. Each line is four cells joined by a tab:

    <file under src/> <container> <attributes> <the item>

- the container is the item's inline modules and its `impl`, `trait`, `struct` or `enum`,
  each with the `cfg` it stands under;
- the attributes are the ones a caller can observe (`cfg`, `cfg_attr`, `derive`,
  `non_exhaustive`, `deprecated` without its note, `repr`, `doc(hidden)`,
  `macro_export`, `async_trait`);
- the item is a function's signature to its body, a struct's or an enum's head, a `pub`
  field, a variant, a trait's item, a `pub use`, a type alias, a constant or a static
  to its `=` (a value is behaviour, not shape), a trait implementation's head and its
  associated types and constants, a macro's name and its whole body (every macro,
  exported or not: a private macro can write a `pub` item).

White space is folded and a trailing comma dropped, so a signature that rustfmt wraps is
the line it was. The lines are sorted, so an item moved inside its file moves nothing.

The bound, stated: the unit is an item written `pub` (or an item of a `pub` trait, a
variant of a `pub` enum), not an item a caller can reach. A `pub` item of a private
module is a line whether or not a re-export names it, so the snapshot holds more than
the public surface and never less of what is written `pub`; a signature a macro writes
is read in the macro's definition (its body is its line) and where the invocation holds
the item's text; a macro body is folded as a signature is (a comma before a closing
bracket dropped), so a comma added or removed there inside a macro moves no line; a type's meaning behind an unchanged name (an alias retargeted in another
file moves its own line alone) is not followed. The target does not enter: an item's `cfg`
is part of its line, so the wasm32 surface is these lines read under that target's `cfg`;
a `cfg` written on a private `mod` declaration or as a file's inner attribute is on no
line, so the wasm32 surface is held by the semver step's wasm32 run alone.

Without a flag the script writes the snapshot. With `--check` it writes nothing and
exits 1, naming the lines that differ and the one command that regenerates the file.

The count of the snapshot's item lines has a budget (#1187), held by
`tests/arch_public_surface_budget_1331.rs`: its `PUBLIC_ITEMS_BASE` plus the signed count of
every fragment under `docs/public-surface.d/` (`<YYYYMMDDTHHMMSSZ>-<slug>.txt`, one line: the
count, a space, what it adds or removes). When the snapshot written is not at the budget, the
writer prints the fragment to add with its count, `+n` or `-n`, and does not write it: the
count is the snapshot's item lines less the budget the guard reads (the base and every
fragment already there), so it is right however many times the writer runs; the words are
what the change's reader reads, and no placeholder lands. `fold <version>` is the release's command:
it refuses a fragment out of form and a snapshot not at the budget, writes the fragments' sum
into `PUBLIC_ITEMS_BASE`, appends their lines under `### <version>` at the end of the folder's
`README.md` (its `## Folded` section), and deletes them; with no fragment it changes nothing.
`--check` also refuses the folder without its `README.md`, and a `PUBLIC_ITEMS_BASE` that is
not the figure that file records before the fragments plus every line folded there: a pull
request of documents alone runs this step and no Rust test.
"""

import argparse
import difflib
from datetime import datetime, timezone
from pathlib import Path
import re
import sys

# The modules beside this file are found in its own folder, searched ahead of every other,
# also under `python3 -I`, which leaves a script's folder off the import path. That folder is
# trusted: it is the checkout this script was fetched in and run from, never a tree it is
# pointed at to read or measure.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cli_paths  # noqa: E402

SNAPSHOT = "docs/public-surface.txt"
REGENERATE = "python3 -B .github/scripts/public_surface.py"
HEADER = (
    "# The public surface: every item the sources declare `pub`, and every macro with its body, one a line (#843).\n"
    "# Written by `" + REGENERATE + "`; never edited by hand.\n"
    "# Cells, tab-separated: file under src/, container, attributes, item.\n"
)

# The budget of the snapshot's item lines (#1187): the base line of the guard, read and written
# in this one form, and the folder of the fragments.
BUDGET = "tests/arch_public_surface_budget_1331.rs"
BASE_LINE = re.compile(r"^const PUBLIC_ITEMS_BASE: usize = ([0-9]+);$", re.M)
FRAGMENTS = "docs/public-surface.d"
FRAGMENTS_GUIDE = "README.md"
FOLDED = "## Folded"
FRAGMENT_NAME = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[a-z0-9]+(?:-[a-z0-9]+)*\.txt$")
FRAGMENT_LINE = re.compile(r"^([+-][1-9][0-9]*) (\S[^\n\r]*)\n\Z")
VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$")

OPEN = {"(": ")", "[": "]", "{": "}"}
CLOSE = set(OPEN.values())
ITEM = re.compile(
    r"(?:(pub)\b(\s*\([^)]*\))?\s*)?"
    r"((?:(?:default|const|async|unsafe|extern)\s+)*)"
    r"(fn|struct|enum|union|trait|impl|mod|use|type|const|static|macro_rules\s*!)(?![A-Za-z0-9_])"
)
MACRO = re.compile(r"[A-Za-z_][A-Za-z0-9_:]*\s*!\s*(?=[({\[])")
KEPT_ATTRIBUTES = re.compile(
    r"#!?\[\s*(?:cfg|cfg_attr|derive|non_exhaustive|repr|macro_export"
    r"|(?:[a-z_]+::)*async_trait|doc\s*\(\s*hidden\s*\))\b"
)
TEST_CFG = re.compile(r"#!?\[cfg\((?:test|all\((?:[^()]*,\s*)?test\s*[,)].*)\)\]$")
PATH_ATTRIBUTE = re.compile(r'#\[path\s*=\s*"([^"]*)"\]')


class SurfaceError(Exception):
    """The sources could not be read as the script reads them."""


def mask(text):
    """Two texts of `text`'s length: comments blanked, and comments and literals blanked."""
    code = list(text)
    shape = list(text)
    i = 0
    n = len(text)

    def blank(target, start, end):
        for k in range(start, end):
            if target[k] != "\n":
                target[k] = " "

    while i < n:
        ch = text[i]
        if text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end == -1 else end
            blank(code, i, end)
            blank(shape, i, end)
            i = end
        elif text.startswith("/*", i):
            depth = 1
            k = i + 2
            while k < n and depth:
                if text.startswith("/*", k):
                    depth += 1
                    k += 2
                elif text.startswith("*/", k):
                    depth -= 1
                    k += 2
                else:
                    k += 1
            blank(code, i, k)
            blank(shape, i, k)
            i = k
        elif ch == '"' or (
            ch in "rbc"
            and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))
            and re.match(r'(?:br|cr|b|c|r)#*"', text[i:i + 8])
        ):
            head = re.match(r'(?:br|cr|b|c|r)?(#*)"', text[i:])
            raw = "r" in text[i:i + head.end() - 1]
            hashes = head.group(1)
            k = i + head.end()
            if raw:
                close = text.find('"' + hashes, k)
                close = n if close == -1 else close
                end = min(n, close + 1 + len(hashes))
                blank(shape, k, close)
            else:
                while k < n and text[k] != '"':
                    k += 2 if text[k] == "\\" else 1
                close = min(k, n)
                end = min(n, close + 1)
                blank(shape, i + head.end(), close)
            i = end
        elif ch == "'":
            quoted = re.match(r"'(?:\\(?:u\{[0-9a-fA-F_]*\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])'", text[i:i + 14])
            if quoted:
                blank(shape, i + 1, i + quoted.end() - 1)
                i += quoted.end()
            else:
                i += 1  # a lifetime
        else:
            i += 1
    return "".join(code), "".join(shape)


def fold(text):
    """One line: white space folded, a trailing comma and the space inside brackets dropped."""
    text = " ".join(text.split())
    text = re.sub(r",\s*([)\]>}])", r"\1", text)
    text = re.sub(r"([(\[<])\s+", r"\1", text)
    text = re.sub(r"\s+([)\]])", r"\1", text)
    return text


class File:
    """One source file, read item by item."""

    def __init__(self, name, text, lines, modules):
        self.name = name
        self.code, self.shape = mask(text)
        self.lines = lines
        self.modules = modules  # (name, path attribute or None, test-only) per `mod x;`

    def skip_space(self, i, end):
        shape = self.shape
        while i < end and shape[i].isspace():
            i += 1
        return i

    def close_of(self, i, end):
        """The index after the group that opens at `i`."""
        shape = self.shape
        depth = 0
        k = i
        while k < end:
            ch = shape[k]
            if ch in OPEN:
                depth += 1
            elif ch in CLOSE:
                depth -= 1
                if depth == 0:
                    return k + 1
            k += 1
        raise SurfaceError(f"{self.name}: a group opened at offset {i} never closes")

    def find_end(self, i, end, stops, through_braces):
        """The index of the nearest of `stops` outside every group from `i`."""
        shape = self.shape
        k = i
        while k < end:
            ch = shape[k]
            if ch in stops:
                return k
            if ch in "([" or (through_braces and ch == "{"):
                k = self.close_of(k, end)
                continue
            k += 1
        return end

    def emit(self, container, attributes, text):
        kept = [fold(a) for a in attributes if KEPT_ATTRIBUTES.match(a)]
        kept += ["#[deprecated]" for a in attributes if re.match(r"#\[\s*deprecated\b", a)]
        self.lines.append("\t".join([self.name, container, " ".join(kept), fold(text)]))

    def attributes_at(self, i, end):
        attributes = []
        while i < end and self.shape[i] == "#":
            k = i + 1
            if k < end and self.shape[k] == "!":
                k += 1
            k = self.skip_space(k, end)
            if k >= end or self.shape[k] != "[":
                break
            close = self.close_of(k, end)
            attributes.append(self.code[i:close])
            i = self.skip_space(close, end)
        return attributes, i

    def parts(self, start, end):
        """The comma-separated parts of a field or variant list, each (attributes, text)."""
        shape = self.shape
        out = []
        piece = start
        angle = 0
        k = start
        while k <= end:
            ch = shape[k] if k < end else ","
            if ch in OPEN and k < end:
                k = self.close_of(k, end)
                continue
            if ch == "<":
                angle += 1
            elif ch == ">" and shape[k - 1] not in "-=" and angle:
                angle -= 1
            elif ch == "," and angle == 0:
                at = self.skip_space(piece, k)
                attributes, at = self.attributes_at(at, k)
                if self.code[at:k].strip():
                    out.append((attributes, self.code[at:k]))
                piece = k + 1
            k += 1
        return out

    def items(self, start, end, kind, container, exported):
        """Reads the items between `start` and `end`.

        `kind` is `module`, `impl` (inherent), `trait` or `trait impl`; `exported` says
        whether an item without a visibility of its own is public (a `pub` trait's).
        """
        shape = self.shape
        code = self.code
        i = start
        while True:
            i = self.skip_space(i, end)
            if i >= end:
                return
            attributes, i = self.attributes_at(i, end)
            if i >= end:
                return
            found = ITEM.match(shape, i, end)
            if not found:
                invoked = MACRO.match(shape, i, end)
                if invoked:
                    opened = invoked.end()
                    close = self.close_of(opened, end)
                    if shape[opened] in "{(":
                        self.items(opened + 1, close - 1, kind, container, exported)
                    i = close
                else:
                    stop = self.find_end(i, end, ";{", False)
                    if stop < end and shape[stop] == "{":
                        i = self.close_of(stop, end)
                    else:
                        i = stop + 1
                continue
            public = found.group(1) == "pub" and not found.group(2)
            word = found.group(4)
            if word.startswith("macro_rules"):
                named = self.skip_space(found.end(), end)
                opened = self.find_end(named, end, "{([", False)
                close = self.close_of(opened, end)
                # every macro, exported or not, with its body: a private macro can write a
                # `pub` item (`key_args!` writes seven args types' fields), so a retype
                # inside a definition moves that definition's line
                self.emit(container, attributes, "macro_rules! " + code[named:opened].strip() + " " + code[opened:close])
                i = close
                continue
            if word in ("use", "type", "const", "static"):
                stop = self.find_end(found.end(), end, ";", True)
                text = code[i:stop]
                if word in ("const", "static"):
                    equals = self.find_end(found.end(), stop, "=", True)
                    text = code[i:equals]
                listed = public or (exported and kind == "trait")
                if kind == "trait impl":
                    listed = word in ("type", "const")
                elif kind == "trait" and word == "use":
                    listed = False
                if listed:
                    self.emit(container, attributes, text)
                i = stop + 1
                continue
            stop = self.find_end(found.end(), end, ";{", False)
            head = code[i:stop]
            body = None
            if stop < end and shape[stop] == "{":
                close = self.close_of(stop, end)
                body = (stop + 1, close - 1)
                i = close
            else:
                i = stop + 1
            cfg = " ".join(fold(a) for a in attributes if re.match(r"#!?\[\s*cfg(?:_attr)?\b", a))
            inside = " ".join(p for p in (container, cfg) if p)
            if word == "fn":
                if (kind in ("module", "impl") and public) or (kind == "trait" and exported):
                    self.emit(container, attributes, head)
            elif word in ("struct", "union"):
                if public:
                    self.emit(container, attributes, head)
                    if body:
                        name = fold(re.sub(r"^.*?\b(?:struct|union)\b", word, head, count=1, flags=re.S))
                        for field_attributes, text in self.parts(*body):
                            # A `redact bytes` / `redact opt` marker before `pub`
                            # (the key_args! content fields) is not part of the
                            # public field: drop it so the field reads as a caller
                            # sees it.
                            text = re.sub(r"^\s*redact\s+(?:bytes|opt)\b\s*", "", text)
                            if re.match(r"pub\s+(?!\()", text.strip()):
                                self.emit(" :: ".join(p for p in (inside, name) if p), field_attributes, text)
            elif word == "enum":
                if public:
                    self.emit(container, attributes, head)
                    if body:
                        name = fold(re.sub(r"^.*?\benum\b", "enum", head, count=1, flags=re.S))
                        for variant_attributes, text in self.parts(*body):
                            self.emit(" :: ".join(p for p in (inside, name) if p), variant_attributes, text)
            elif word == "trait":
                if public:
                    self.emit(container, attributes, head)
                if body:
                    name = fold(re.sub(r"^.*?\btrait\b", "trait", head, count=1, flags=re.S))
                    self.items(*body, "trait", " :: ".join(p for p in (inside, name) if p), public)
            elif word == "impl":
                folded = fold(head)
                of_trait = self.names_a_trait(head)
                if of_trait:
                    self.emit(container, attributes, head)
                if body:
                    self.items(
                        *body,
                        "trait impl" if of_trait else "impl",
                        " :: ".join(p for p in (inside, folded) if p),
                        False,
                    )
            elif word == "mod":
                name = re.search(r"\bmod\s+([A-Za-z0-9_]+)", head).group(1)
                test_only = any(TEST_CFG.match(fold(a).replace(" ", "")) for a in attributes)
                if public and not test_only:
                    self.emit(container, attributes, head)
                if body is None:
                    path = None
                    for attribute in attributes:
                        named = PATH_ATTRIBUTE.match(fold(attribute))
                        if named:
                            path = named.group(1)
                    self.modules.append((name, path, test_only, kind == "module" and not container))
                elif not test_only:
                    self.items(*body, "module", " :: ".join(p for p in (inside, "mod " + name) if p), False)

    @staticmethod
    def names_a_trait(head):
        """Whether an `impl` head reads `impl Trait for Type` (a `for` outside every `<>`)."""
        angle = 0
        text = " ".join(head.split())
        for k, ch in enumerate(text):
            if ch == "<":
                angle += 1
            elif ch == ">" and text[k - 1] not in "-=" and angle:
                angle -= 1
            elif angle == 0 and text.startswith(" for ", k) and not text.startswith(" for<", k):
                return True
        return False


def surface(root):
    """The snapshot's lines for the crate at `root`, sorted."""
    src = Path(root) / "src"
    lines = []
    queue = [src / "lib.rs"]
    seen = set()
    while queue:
        path = queue.pop()
        if path in seen:
            continue
        seen.add(path)
        text = path.read_text(encoding="utf-8")
        if re.match(r"(?:\s|//[^\n]*\n)*#!\[cfg\(test\)\]", text):
            continue
        modules = []
        reader = File(path.relative_to(src).as_posix(), text, lines, modules)
        reader.items(0, len(text), "module", "", False)
        home = path.parent if path.name in ("lib.rs", "mod.rs") else path.with_suffix("")
        for name, named_path, test_only, top in modules:
            if test_only:
                continue
            if not top:
                raise SurfaceError(f"{reader.name}: `mod {name};` inside an inline module is not followed")
            if named_path is not None:
                candidates = [path.parent / named_path]
            else:
                candidates = [home / f"{name}.rs", home / name / "mod.rs"]
            found = [c for c in candidates if c.is_file()]
            if len(found) != 1:
                raise SurfaceError(f"{reader.name}: `mod {name};` names {len(found)} files")
            queue.append(found[0])
    return sorted(lines)


def render(lines):
    return HEADER + "".join(line + "\n" for line in lines)


def check(root):
    """The differences between the sources and the snapshot, as lines to print."""
    wanted = render(surface(root))
    path = Path(root) / SNAPSHOT
    held = path.read_text(encoding="utf-8") if path.is_file() else ""
    if held == wanted:
        return []
    moved = [
        line
        for line in difflib.unified_diff(
            held.splitlines(), wanted.splitlines(), "the snapshot", "the sources", lineterm="", n=0
        )
        if line[:1] in "+-" and line[:3] not in ("+++", "---")
    ]
    out = [f"{SNAPSHOT} is not the sources' public surface: {len(moved)} line(s) differ."]
    out += ["  " + line.replace("\t", " | ") for line in moved[:40]]
    if len(moved) > 40:
        out.append(f"  ... and {len(moved) - 40} more")
    out.append(
        "A public item was added, removed or retyped. If that is the change you mean, run "
        f"`{REGENERATE}` and commit {SNAPSHOT} with it; the diff of that file is the "
        "change a caller sees."
    )
    return out


def item_count(text):
    """The item lines of a snapshot's text: every line neither blank nor the header's `#`."""
    return sum(1 for line in text.split("\n") if line.strip() and not line.startswith("#"))


def base_of(root):
    """`PUBLIC_ITEMS_BASE` and the guard's text, or `None` for a tree with no guard."""
    path = Path(root) / BUDGET
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    found = BASE_LINE.findall(text)
    if len(found) != 1:
        raise SurfaceError(f"{BUDGET} writes `const PUBLIC_ITEMS_BASE: usize = <n>;` {len(found)} times, where it writes it once")
    return int(found[0]), text


def fragments(root):
    """(name, count, words) of every fragment, by name; a file of the folder that is no
    fragment but its guide is refused, as the guard refuses it."""
    folder = Path(root) / FRAGMENTS
    found = []
    for path in sorted(folder.iterdir()) if folder.is_dir() else []:
        if path.name == FRAGMENTS_GUIDE:
            continue
        try:
            text = path.read_bytes().decode("utf-8") if path.is_file() else None
        except UnicodeDecodeError:
            text = None
        line = FRAGMENT_LINE.match(text) if text is not None else None
        if not FRAGMENT_NAME.match(path.name) or line is None:
            raise SurfaceError(
                f"{FRAGMENTS}/{path.name} is no fragment: `<YYYYMMDDTHHMMSSZ>-<slug>.txt` holding one line, "
                "its signed count, a space and what it adds or removes")
        found.append((path.name, int(line.group(1)), line.group(2)))
    return found


def budget(root):
    """The budget the guard reads, or `None` for a tree with no guard."""
    held = base_of(root)
    return None if held is None else held[0] + sum(count for _, count, _ in fragments(root))


FOLDED_START = re.compile(r"^PUBLIC_ITEMS_BASE before the fragments: `([0-9]+)`\.$", re.M)
FOLDED_LINE = re.compile(r"^- `([+-][1-9][0-9]*)`")


def budget_problems(root):
    """What `--check` refuses of the budget's folder, which a pull request of documents alone
    can move: the folder's `README.md` gone, or `PUBLIC_ITEMS_BASE` not the figure it records
    before the fragments plus every line folded under `## Folded`."""
    held = base_of(root)
    if held is None:
        return []
    guide = Path(root) / FRAGMENTS / FRAGMENTS_GUIDE
    if not guide.is_file():
        return [f"{FRAGMENTS}/{FRAGMENTS_GUIDE} is missing: the folder keeps its own file between releases, "
                "and the guard refuses a tree without it"]
    words = guide.read_text(encoding="utf-8")
    starts = FOLDED_START.findall(words)
    lines = words.split("\n")
    if len(starts) != 1 or FOLDED not in lines:
        return [f"{FRAGMENTS}/{FRAGMENTS_GUIDE} records no `PUBLIC_ITEMS_BASE before the fragments: `<n>`.` "
                f"once, or holds no `{FOLDED}` section"]
    folded = int(starts[0])
    for line in lines[lines.index(FOLDED) + 1:]:
        if line.startswith("- `"):
            count = FOLDED_LINE.match(line)
            if count is None:
                return [f"{FRAGMENTS}/{FRAGMENTS_GUIDE}: `{line}` is no folded line"]
            folded += int(count.group(1))
    if held[0] != folded:
        return [f"PUBLIC_ITEMS_BASE in {BUDGET} is {held[0]}, where the figure before the fragments and every "
                f"line folded in {FRAGMENTS}/{FRAGMENTS_GUIDE} sum to {folded}: the fold alone moves it"]
    return []


def fragment_note(root, items):
    """The line naming the fragment a snapshot of `items` item lines needs, or `None`."""
    wanted = budget(root)
    if wanted is None or items == wanted:
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return (f"{SNAPSHOT} holds {items} item lines and the budget is {wanted}: add "
            f"{FRAGMENTS}/{stamp}-<slug>.txt holding one line, `{items - wanted:+d} <what it adds or removes>`")


def fold_budget(root, version):
    """The release's fold of the budget's fragments; returns the lines to print."""
    if not VERSION.match(version):
        raise SurfaceError(f"`{version}` is no version")
    held = base_of(root)
    if held is None:
        raise SurfaceError(f"{BUDGET} is missing")
    base, text = held
    found = fragments(root)
    if not found:
        return [f"{FRAGMENTS}: no fragment; nothing folded"]
    total = base + sum(count for _, count, _ in found)
    items = item_count((Path(root) / SNAPSHOT).read_text(encoding="utf-8"))
    if items != total:
        raise SurfaceError(f"{SNAPSHOT} holds {items} item lines and the budget is {total}: the guard refuses this tree, and the fold does too")
    guide = Path(root) / FRAGMENTS / FRAGMENTS_GUIDE
    words = guide.read_text(encoding="utf-8") if guide.is_file() else ""
    if FOLDED not in words.split("\n"):
        raise SurfaceError(f"{FRAGMENTS}/{FRAGMENTS_GUIDE} holds no `{FOLDED}` section")
    if f"### {version}" in words.split("\n"):
        raise SurfaceError(f"{FRAGMENTS}/{FRAGMENTS_GUIDE} already holds `### {version}`")
    section = f"\n### {version}\n\n" + "".join(f"- `{count:+d}` {line}\n" for _, count, line in found)
    guide.write_text(words.rstrip("\n") + "\n" + section, encoding="utf-8")
    (Path(root) / BUDGET).write_text(
        BASE_LINE.sub(f"const PUBLIC_ITEMS_BASE: usize = {total};", text), encoding="utf-8")
    for name, _, _ in found:
        (Path(root) / FRAGMENTS / name).unlink()
    return [f"PUBLIC_ITEMS_BASE: {base} -> {total}; {len(found)} fragment(s) folded under `### {version}`"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="write nothing; exit 1 when the snapshot is stale")
    parser.add_argument("fold", nargs="*", metavar="fold <version>", help="fold the budget's fragments at a release")
    parser.add_argument("--root", type=cli_paths.output_text, default=str(Path(__file__).resolve().parents[2]), help="the crate's root")
    args = parser.parse_args(argv)
    if args.fold and (len(args.fold) != 2 or args.fold[0] != "fold" or args.check):
        parser.error("the one command is `fold <version>`, without --check")
    try:
        if args.fold:
            for line in fold_budget(args.root, args.fold[1]):
                print(line)
            return 0
        if args.check:
            problems = check(args.root) + budget_problems(args.root)
            for line in problems:
                print(line, file=sys.stderr)
            return 1 if problems else 0
        lines = surface(args.root)
        (Path(args.root) / SNAPSHOT).write_text(render(lines), encoding="utf-8")
        print(f"{SNAPSHOT}: {len(lines)} lines")
        note = fragment_note(args.root, len(lines))
        if note:
            print(note)
        return 0
    except SurfaceError as error:
        print(f"public_surface.py: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

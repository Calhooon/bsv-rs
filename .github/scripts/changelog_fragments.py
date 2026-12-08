"""The changelog between releases: one small file a change under `changelog.d/`, folded into
`CHANGELOG.md` by the release commit.

Every pull request used to insert its entry at one place of `CHANGELOG.md`, the top of
`[Unreleased]`, so every pair of pull requests shared that line: a rebase of one over the other
either conflicted there or, where the context had moved, put the entry inside a neighbour's or
inside a released section with no conflict reported. A change now adds one file and edits no
shared one:

    changelog.d/<utc-stamp>-<slug>.md      20261205T001500Z-changelog-fragments.md

- `<utc-stamp>` is `YYYYMMDDTHHMMSSZ`, the time the entry was written, in UTC, a date and a
  time of the calendar (`name <slug>` prints the path for now);
- `<slug>` is lower-case letters and digits in words joined by `-`;
- the file holds the entry as it was written into `CHANGELOG.md` before: a `### ` heading on its
  opening line (`### Fixed: ... (#123)`), its paragraphs or bullets, its `Migration:` paragraph,
  and the `### Notes: cross-SDK parity` heading that belongs to it, if any; one entry a file.

The folder keeps one file of its own, `changelog.d/README.md`, which states the form above for
whoever opens the folder: it is no fragment, every command skips it by its name, and the fold
leaves it, so the folder, which the guides name, stands after a release.

`CHANGELOG.md`'s `[Unreleased]` section holds nothing between releases but the block
`line_summary.py` writes while a line is in prerelease (between its two marker comments).

The commands:

- `assemble` prints the text of `[Unreleased]` as it would stand: the generated block the file
  holds, then the fragments, the newest stamp ahead (two of one stamp by slug, whatever order
  the folder lists them in). Printed or returned to a caller (`assembled()`), never committed
  between releases.
- `--check` exits 1, naming each fault, when a file under `changelog.d/` but its own
  `README.md` is not named in the form or its stamp is no date and time of the calendar, a
  fragment does not parse as an entry (the Release page's own reader, `entries()` of
  `front_pages.py`, lists none in it), does not open with a `### ` heading, holds a second
  entry's heading, a `## ` heading or a line summary marker, is a bare kind heading with
  several bullets (as many entries to that reader), or is not ended by exactly one newline; when
  `CHANGELOG.md`'s `[Unreleased]` holds anything but the generated block; and when the section
  of the manifest's version is absent or empty (a release cut without the fold).
- `fold <version> <date>` is the release pull request's one command: it writes
  `## [<version>] - <date>` where `## [Unreleased]` stood, with what `assemble` prints under
  it (the same order: the block, then the fragments, the newest stamp ahead), leaves an empty
  `## [Unreleased]` above it, and deletes the fragments. It refuses a tree
  `--check` refuses, a version or a date not in form, a version the changelog already names,
  and a tree with no fragment and no generated block (an empty section).
- `name <slug>` prints the path of a new fragment stamped now.

No command reaches the network. `test_changelog_fragments.py` holds each of them.
"""

from datetime import datetime, timezone
from pathlib import Path
import re
import sys

# The modules beside this file are found in its own folder, searched ahead of every other,
# also under `python3 -I`, which leaves a script's folder off the import path. That folder is
# trusted: it is the checkout this script was fetched in and run from, never a tree it is
# pointed at to read or measure.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import front_pages as fp  # noqa: E402
import line_summary as ls  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
FOLDER = "changelog.d"
# the folder's own file, no fragment: skipped by every command by its name, left by the fold
GUIDE = "README.md"
NAME = re.compile(r"^([0-9]{8}T[0-9]{6}Z)-([a-z0-9]+(?:-[a-z0-9]+)*)\.md$")
VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$")
DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
UNRELEASED = "## [Unreleased]"
FORM = f"`{FOLDER}/<YYYYMMDDTHHMMSSZ>-<slug>.md`"


def named(name):
    """The (stamp, slug) of a fragment's name, or `None`: the form, and the stamp a date and a
    time of the calendar (`20261399T256199Z` is fourteen digits and no time)."""
    match = NAME.match(name)
    if match is None:
        return None
    stamp = match.group(1)
    try:
        datetime(int(stamp[0:4]), int(stamp[4:6]), int(stamp[6:8]),
                 int(stamp[9:11]), int(stamp[11:13]), int(stamp[13:15]))
    except ValueError:
        return None
    return stamp, match.group(2)


def fragments(root=ROOT):
    """(name, text) of every file under `changelog.d/` named in the form, the newest stamp
    ahead, two of one stamp by slug; a text that is not UTF-8 is `None`."""
    folder = Path(root) / FOLDER
    found = []
    if folder.is_dir():
        for path in folder.iterdir():
            match = named(path.name)
            if match is None or not path.is_file():
                continue
            try:
                text = path.read_bytes().decode("utf-8")
            except UnicodeDecodeError:
                text = None
            found.append((match[0], match[1], path.name, text))
    found.sort(key=lambda f: f[1])
    found.sort(key=lambda f: f[0], reverse=True)
    return [(name, text) for _, _, name, text in found]


def strays(root=ROOT):
    """The names under `changelog.d/` that are no fragment's: a file not named in the form, one
    whose stamp is no date and time, or a folder; the folder's own file (`GUIDE`) is none."""
    folder = Path(root) / FOLDER
    if not folder.is_dir():
        return []
    return sorted(p.name for p in folder.iterdir()
                  if (named(p.name) is None or not p.is_file()) and not guide(p))


def guide(path):
    """Whether `path` is the folder's own file: `GUIDE`, a file, read case for case."""
    return path.name == GUIDE and path.is_file()


def fragment_refusals(name, text):
    """Why `text` is no entry, each refusal one line naming the file; empty when it is one."""
    where = f"{FOLDER}/{name}"
    if text is None:
        return [f"{where}: not UTF-8 text"]
    out = []
    lines = text.split("\n")
    if "\r" in text:
        out.append(f"{where}: a carriage return; the changelog's lines end with a newline alone")
    if not lines[0].startswith("### ") or not lines[0][4:].strip():
        out.append(f"{where}: does not open with a `### ` heading (line 1 is the entry's heading)")
    elif lines[0].startswith("### Notes"):
        out.append(f"{where}: opens with a `### Notes` heading; the notes follow their entry in its own file")
    if not text.endswith("\n") or text.endswith("\n\n"):
        out.append(f"{where}: not ended by exactly one newline")
    entry = False
    for number, line in enumerate(lines, 1):
        if line.startswith("### ") and not line.startswith("### Notes"):
            if entry:
                out.append(f"{where}:{number}: a second entry's heading; a fragment is one entry, "
                           "each further entry a file of its own")
            entry = True
        if line.startswith("## "):
            out.append(f"{where}:{number}: a `## ` heading; a fragment is one entry of a section, never a section")
        if "<!-- line-summary" in line:
            out.append(f"{where}:{number}: a line summary marker; that block is line_summary.py's, in CHANGELOG.md")
    listed, _, _ = fp.entries(lines)
    body = any(line.strip() and not line.startswith("#") for line in lines)
    if not out and len(listed) > 1:
        out.append(f"{where}: the notes' reader lists {len(listed)} entries in it (a bare kind heading "
                   "with a bullet each); a fragment is one entry, each further entry a file of its own")
    if not out and (not listed or not body):
        out.append(f"{where}: does not parse as an entry (the notes' reader lists none in it: a "
                   "`### <Kind>: <what>` heading, then its text)")
    return out


def unreleased_span(lines):
    """(heading's index, end exclusive) of the `[Unreleased]` section; raises `ValueError` when
    the heading is absent, repeated, or not the changelog's leading `## [` heading."""
    heads = [i for i, line in enumerate(lines) if line.startswith("## [")]
    named = [i for i in heads if re.match(r"^## \[Unreleased\](\s|$)", lines[i])]
    if len(named) != 1:
        raise ValueError(f"CHANGELOG.md has {len(named)} `{UNRELEASED}` headings; it has exactly one")
    if named[0] != heads[0] or lines[named[0]] != UNRELEASED:
        raise ValueError(f"CHANGELOG.md's leading `## [` heading is not `{UNRELEASED}` alone on its line")
    end = next((i for i in heads if i > named[0]), len(lines))
    return named[0], end


def generated_block(lines):
    """(the generated block's lines of `[Unreleased]`, the other lines of it that are not blank,
    each with its line number): the block is `line_summary.py`'s, between its two markers."""
    head, end = unreleased_span(lines)
    block, beside, i = [], [], head + 1
    while i < end:
        if ls.BEGIN.match(lines[i]):
            stop = next((j for j in range(i + 1, end) if lines[j] == ls.END), None)
            if stop is None:
                beside.append((i + 1, lines[i]))
                i += 1
                continue
            if block:
                beside.append((i + 1, lines[i]))
            else:
                block = lines[i:stop + 1]
            i = stop + 1
            continue
        if lines[i].strip():
            beside.append((i + 1, lines[i]))
        i += 1
    return block, beside


def section_lines(block, found):
    """The lines under the `[Unreleased]` heading as they would stand: a blank line, the
    generated block, each fragment, a blank line after each."""
    out = [""]
    if block:
        out += block + [""]
    for _, text in found:
        out += text.rstrip("\n").split("\n") + [""]
    return out


def assembled(root=ROOT, changelog=None):
    """The whole changelog with `[Unreleased]` as it would stand: what a reader of the section
    between releases reads in place of the file."""
    if changelog is None:
        changelog = (Path(root) / "CHANGELOG.md").read_text(encoding="utf-8")
    lines = changelog.splitlines()
    head, end = unreleased_span(lines)
    block, _ = generated_block(lines)
    found = [(n, t) for n, t in fragments(root) if t is not None]
    lines[head + 1:end] = section_lines(block, found)
    return "\n".join(lines) + ("\n" if changelog.endswith("\n") else "")


def manifest_version(root=ROOT):
    manifest = (Path(root) / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'^\[package\]$(?:(?!^\[).)*?^version\s*=\s*"([^"]+)"', manifest, re.M | re.S)
    if match is None:
        raise ValueError("the manifest's `[package]` table names no version")
    return match.group(1).split("+", 1)[0]


def tree_refusals(root=ROOT):
    """The faults of the fragments and of `[Unreleased]`, each one line."""
    out = []
    for name in strays(root):
        if NAME.match(name) is not None and named(name) is None:
            out.append(f"{FOLDER}/{name}: the stamp is no date and time of the calendar; "
                       f"the form is {FORM}, the stamp the UTC time the entry is written")
        else:
            out.append(f"{FOLDER}/{name}: not a fragment's name; the form is {FORM}")
    for name, text in fragments(root):
        out += fragment_refusals(name, text)
    changelog = (Path(root) / "CHANGELOG.md").read_text(encoding="utf-8")
    try:
        _, beside = generated_block(changelog.splitlines())
    except ValueError as error:
        return out + [str(error)]
    for number, line in beside:
        shown = line if len(line) <= 80 else line[:77] + "..."
        out.append(f"CHANGELOG.md:{number}: text under `{UNRELEASED}` beside the generated block "
                   f"(`{shown}`); an entry is a file of its own, {FORM}")
    return out


def release_refusals(root=ROOT):
    """The refusal of a release cut without the fold: the manifest's version names a section of
    the changelog, and the section holds text."""
    version = manifest_version(root)
    changelog = (Path(root) / "CHANGELOG.md").read_text(encoding="utf-8")
    try:
        held = fp.section(changelog, version)
    except fp.Stop:
        return [f"CHANGELOG.md has no `## [{version}]` heading while the manifest's version is {version}; "
                f"the release pull request runs `changelog_fragments.py fold {version} <date>`"]
    if not any(line.strip() for line in held):
        return [f"CHANGELOG.md's `## [{version}]` section is empty; the release pull request runs "
                f"`changelog_fragments.py fold {version} <date>`, which writes the fragments under it"]
    return []


def fold(version, date, root=ROOT):
    """Write the release's section from the fragments and delete them; returns the fragments'
    names. Raises `ValueError`, the tree untouched, on a refusal."""
    if VERSION.match(version) is None:
        raise ValueError(f"`{version}` is no version (X.Y.Z or X.Y.Z-pre)")
    if DATE.match(date) is None:
        raise ValueError(f"`{date}` is no date (YYYY-MM-DD)")
    refusals = tree_refusals(root)
    if refusals:
        raise ValueError("the tree is not one `--check` passes:\n" + "\n".join(refusals))
    path = Path(root) / "CHANGELOG.md"
    changelog = path.read_text(encoding="utf-8")
    lines = changelog.splitlines()
    if any(re.match(r"^## \[" + re.escape(version) + r"\](\s|$)", line) for line in lines):
        raise ValueError(f"CHANGELOG.md already has a `## [{version}]` heading")
    head, end = unreleased_span(lines)
    block, _ = generated_block(lines)
    found = fragments(root)
    if not block and not found:
        raise ValueError(f"no fragment under `{FOLDER}/` and no generated block: the section would be empty")
    lines[head + 1:end] = ["", f"## [{version}] - {date}"] + section_lines(block, found)
    path.write_text("\n".join(lines) + ("\n" if changelog.endswith("\n") else ""), encoding="utf-8")
    for name, _ in found:
        (Path(root) / FOLDER / name).unlink()
    return [name for name, _ in found]


def main(argv, root=ROOT):
    if argv == ["--check"]:
        refusals = tree_refusals(root) + release_refusals(root)
        for line in refusals:
            print(line)
        if refusals:
            return 1
        print(f"{FOLDER}: {len(fragments(root))} fragment(s), each an entry; "
              f"CHANGELOG.md's `{UNRELEASED}` holds the generated block alone")
        return 0
    if argv == ["assemble"]:
        lines = (Path(root) / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
        block, _ = generated_block(lines)
        found = [(n, t) for n, t in fragments(root) if t is not None]
        sys.stdout.write("\n".join(section_lines(block, found)) + "\n")
        return 0
    if len(argv) == 3 and argv[0] == "fold":
        try:
            folded = fold(argv[1], argv[2], root)
        except ValueError as error:
            print(f"fold refused: {error}")
            return 1
        print(f"CHANGELOG.md: `## [{argv[1]}] - {argv[2]}` written from {len(folded)} fragment(s), "
              f"each deleted from `{FOLDER}/`")
        return 0
    if len(argv) == 2 and argv[0] == "name":
        name = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{argv[1]}.md"
        if named(name) is None:
            print(f"`{argv[1]}` is no slug (lower-case letters and digits, words joined by `-`)")
            return 1
        print(f"{FOLDER}/{name}")
        return 0
    print("usage: changelog_fragments.py assemble | --check | fold <version> <date> | name <slug>")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

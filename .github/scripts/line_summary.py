"""The release line's summary block in `CHANGELOG.md`: every break of the line with its
migration, every advisory its sections name, and the rest counted by kind.

The Release page's notes are read from the tag's changelog section alone (`notes()` of
`front_pages.py`): each `### ` heading a bullet, each `Migration:` paragraph under a heading
that is not a `### Notes` heading a migration line. A line released after prereleases keeps its
entries in the prerelease sections (`## [0.9.0-beta.1]` to `## [0.9.0-beta.13]`), so the
section the release turns `[Unreleased]` into holds none of them. This script writes, into that
section, a block the reader reads as it reads any entry:

- one `### ` heading for every breaking entry of the line's prerelease sections (a heading that
  says `(breaking)`), its own heading's text, and under it one `Migration:` paragraph: the
  entry's own migration, the section it stands in and its rows in `docs/MIGRATION-0.9.md`;
- one `### Changed (breaking):` heading for every row of the migration page's tables 1, 2 and 4
  that no such entry points at (a break the prerelease sections did not mark), its migration
  the row's own fix;
- one `### Security:` heading for every advisory id (`GHSA-...`) the sections name, with the
  heading of the entry that names it (an advisory id stands in the changelog only once it is
  published: a fix of an unpublished advisory is worked off the public repository);
- one `### Summary:` heading counting the line's other entries by kind and saying where each
  stands in full.

Breaks lead, ordered by the migration page's rows (its table 1 is ordered by how many listed
dependents meet each break), so the first screen of the notes is the breaks a caller meets most.

The block lies between two marker comments that name the line. It is generated, never edited by
hand: `python3 -B .github/scripts/line_summary.py` writes it (into `[Unreleased]`, after its
heading, when the changelog holds none), `--check` exits 1 when the changelog's block is not
what the sources give. The entries that land beside the block are fragments under `changelog.d/`
(`changelog_fragments.py`), which the release's fold writes behind it; they are not the block's:
they stand in the section the release carries already. `test_line_summary.py` holds the block to
its sources and to the reader. No network.
"""

from collections import Counter
from pathlib import Path
import re
import sys

# The modules beside this file are found in its own folder, searched ahead of every other,
# also under `python3 -I`, which leaves a script's folder off the import path. That folder is
# trusted: it is the checkout this script was fetched in and run from, never a tree it is
# pointed at to read or measure.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import front_pages as fp  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CHANGELOG = ROOT / "CHANGELOG.md"
MANIFEST = ROOT / "Cargo.toml"
PAGE_PATH = "docs/MIGRATION-0.9.md"
PAGE = ROOT / PAGE_PATH
PAGE_URL = "https://github.com/Calhooon/bsv-rs/blob/main/" + PAGE_PATH

BEGIN = re.compile(r"^<!-- line-summary ([0-9]+\.[0-9]+\.[0-9]+) begin: .* -->$")
END = "<!-- line-summary end -->"
GHSA = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}")
NUMBER = re.compile(r"#\d+")
# a number that names a whole programme of changes, not one of them: shared by too many rows to
# point an entry at any one
UMBRELLA = {"#843"}
# backticked names too common to tie an entry to a row
COMMON = {"Result", "Option", "Some", "None", "String", "Txid", "Vec", "new", "default",
          "Default", "Error", "self", "Send", "Sync", "true", "false", "u32", "u64", "str",
          "to_string", "from_hex", "Ok", "Err"}
TABLES = {"1": "## 1. ", "2": "## 2. ", "4": "## 4. "}


def version_of(manifest):
    match = re.search(r'^\[package\]$(?:(?!^\[).)*?^version\s*=\s*"([^"]+)"', manifest, re.M | re.S)
    if match is None:
        raise ValueError("the manifest's `[package]` table names no version")
    return match.group(1)


def line_of(manifest):
    return re.split(r"[-+]", version_of(manifest), maxsplit=1)[0]


def line_before(line):
    """The minor line before a minor line `X.Y.0`: `0.8` before `0.9.0`, `1.x` before `2.0.0` (a patch line has no block)."""
    major, minor, _ = (int(n) for n in line.split("."))
    return f"{major}.{minor - 1}" if minor else f"{major - 1}.x"


def prereleases(changelog, line):
    """The line's prerelease sections, in the changelog's order (newest first)."""
    return [v for v in re.findall(r"^## \[([^\]]+)\]", changelog, re.M) if v.startswith(line + "-")]


def kind_of(heading):
    return re.split(r"[ :(]", heading, maxsplit=1)[0]


def breaking_entries(lines):
    """(heading, lines) of each `### ` heading saying `(breaking)`, its lines to the next `### `."""
    out, current = [], None
    for line in lines:
        if line.startswith("### "):
            current = [line] if "(breaking)" in line else None
            if current is not None:
                out.append((line[4:].strip(), current))
        elif current is not None:
            current.append(line)
    return out


def migration_of(lines):
    """The entry's migration as the reader reads it: its `Migration:` paragraphs, joined."""
    _, _, migrations = fp.entries(lines)
    texts = [t.removeprefix("Migration:").removeprefix("Migration.").strip() for _, t in migrations]
    return " ".join(t for t in texts if t)


def names(text):
    """The backticked names of a text, each path's last segment without its call parentheses."""
    out = set()
    for code in re.findall(r"`([^`]+)`", text):
        for path in re.split(r"[\s,]+", code):
            last = re.sub(r"\(.*$", "", path.split("::")[-1]).strip("&*.;:")
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{3,}", last or "") and last not in COMMON:
                out.add(last)
    return out


def cells(row):
    """A Markdown table row's cells, `\\|` inside a cell kept as `|`."""
    parts = re.split(r"(?<!\\)\|", row.strip())[1:-1]
    return [p.strip().replace("\\|", "|") for p in parts]


def page_rows(page):
    """(table, row, item, fix, numbers) of every row of the page's tables 1, 2 and 4: the row is
    its number in its table, counted from 1."""
    out, table, count = [], None, 0
    for line in page.splitlines():
        if line.startswith("## "):
            table = next((t for t, head in TABLES.items() if line.startswith(head)), None)
            count = 0
            continue
        if table is None or not line.startswith("| ") or line.startswith("| #") \
                or line.startswith("| Item") or line.startswith("| What changed"):
            continue
        row = cells(line)
        count += 1
        if table == "1":
            item, fix, change = row[1], row[4], row[5]
        elif table == "2":
            item, fix, change = row[0], row[2], row[3]
        else:
            item, fix, change = row[0], row[2], row[3]
        out.append((table, count, item, fix, set(NUMBER.findall(change))))
    return out


def pointers(heading, rows):
    """The rows an entry points at: a number it names that is no programme's, or a backticked
    name of its heading the row's item names."""
    numbers = set(NUMBER.findall(heading)) - UMBRELLA
    own = names(heading)
    found = []
    for table, count, item, _, row_numbers in rows:
        if numbers & (row_numbers - UMBRELLA) or own & names(item):
            found.append((table, count))
    return found


def rank(ghsa, heading):
    """Where an advisory id stands, best first: the heading names it, a `Security` entry's text
    names it, a section's opening paragraph names it, another entry's text names it."""
    if heading and ghsa in heading:
        return 0
    if heading and heading.startswith("Security"):
        return 1
    if heading is None:
        return 2
    return 3


def where(found):
    if not found:
        return f"{PAGE_PATH} has the line's breaks with their compile errors"
    by_table = {}
    for table, count in found:
        by_table.setdefault(table, []).append(str(count))
    said = "; ".join(f"table {t}, row{'s' if len(r) > 1 else ''} {', '.join(r)}"
                     for t, r in sorted(by_table.items()))
    return f"the rows of {PAGE_PATH} that name its items: {said}"


def summary(changelog, page, line):
    """The block's lines, its markers included."""
    rows = page_rows(page)
    order = {(t, c): i for i, (t, c, *_rest) in enumerate(rows)}
    sections = prereleases(changelog, line)
    breaks, counts, advisories, total = [], Counter(), {}, 0
    for version in sections:
        lines = fp.section(changelog, version)
        listed, _, _ = fp.entries(lines)
        total += len(listed)
        breaking = breaking_entries(lines)
        broken = {h for h, _ in breaking}
        counts.update(kind_of(h) for h in listed if h not in broken)
        for heading, entry in breaking:
            migration = migration_of(entry)
            found = pointers(heading, rows)
            breaks.append((heading, version, migration, found))
        heading = None
        for text in lines:
            if text.startswith("### "):
                heading = text[4:].strip()
            for ghsa in GHSA.findall(text):
                named = rank(ghsa, heading)
                held = advisories.get(ghsa)
                # the better place wins; of two alike, the older section (read later)
                if held is None or named <= held[0]:
                    advisories[ghsa] = (named, version, heading)
    pointed = {p for _, _, _, found in breaks for p in found}
    first = len(rows)
    breaks.sort(key=lambda b: min((order[p] for p in b[3]), default=first))
    unmarked = [r for r in rows if (r[0], r[1]) not in pointed]

    out = [f"<!-- line-summary {line} begin: written by .github/scripts/line_summary.py from the "
           f"{line} prerelease sections below and {PAGE_PATH}; do not edit by hand -->", ""]
    kinds = ", ".join(f"{n} {k}" for k, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
    out += [f"### Summary: the {line} line's {len(breaks) + len(unmarked)} breaking changes from "
            f"the {line_before(line)} line lead this section, each with its migration; [{PAGE_PATH}]({PAGE_URL}) "
            "has each with its compile error and its fix", ""]
    for heading, version, migration, found in breaks:
        out += [f"### {heading}", "",
                f"Migration: {migration} (Restated from `[{version}]`; {where(found)}.)", ""]
    for table, count, item, fix, numbers in unmarked:
        said = ", ".join(sorted(numbers, key=lambda n: int(n[1:])))
        heading = f"{item.rstrip('.')}{f' ({said})' if said else ''}"
        fix = fix.rstrip(".")
        if table == "4":
            fix = f"the answer changes with no compile error; to keep the old answer: {fix}"
        out += [f"### Changed (breaking): {heading}", "",
                f"Migration: {fix}. (From {PAGE_PATH}: table {table}, row {count}.)", ""]
    for ghsa, (_, version, heading) in sorted(advisories.items(), key=lambda kv: (kv[1][0], kv[0])):
        # a long dash a heading carries is written as a colon here (the block's own text)
        said = re.sub(r"\s*[\u2013\u2014]\s*", ": ", heading) if heading else None
        place = f"its entry: {said}" if said else "the section's opening paragraph names it"
        out += [f"### Security: the line carries the fix for {ghsa} (`[{version}]`, {place})", ""]
    out += [f"### Summary: the {line} line's {total} entries in its {len(sections)} prerelease "
            f"sections: {len(breaks)} breaking, restated above, and {kinds}; each stands in full "
            f"in its section below (`[{sections[-1]}]` to `[{sections[0]}]`)" if sections else
            f"### Summary: the {line} line has no prerelease section", ""]
    out.append(END)
    return out


def located(changelog):
    """(start, end, line) of the block's lines in the changelog, end exclusive, else `None`."""
    lines = changelog.splitlines()
    for i, text in enumerate(lines):
        match = BEGIN.match(text)
        if match:
            end = next((j for j in range(i + 1, len(lines)) if lines[j] == END), None)
            if end is None:
                raise ValueError("the line summary's begin marker has no end marker")
            return i, end + 1, match.group(1)
    return None


def written(changelog, page, line):
    """The changelog with its block regenerated (inserted after `## [Unreleased]` when absent)."""
    lines = changelog.splitlines()
    found = located(changelog)
    if found is not None:
        start, end, line = found
    else:
        head = next((i for i, t in enumerate(lines) if t.startswith("## [Unreleased]")), None)
        if head is None:
            raise ValueError("CHANGELOG.md has no `## [Unreleased]` heading")
        start = end = head + 2
        lines[start:start] = [""]
    lines[start:end] = summary(changelog, page, line)
    return "\n".join(lines) + ("\n" if changelog.endswith("\n") else "")


def main(argv):
    changelog = CHANGELOG.read_text(encoding="utf-8")
    page = PAGE.read_text(encoding="utf-8")
    line = line_of(MANIFEST.read_text(encoding="utf-8"))
    new = written(changelog, page, line)
    if "--check" in argv:
        if new != changelog:
            print("CHANGELOG.md: the line summary is not what its sources give; run "
                  "`python3 -B .github/scripts/line_summary.py` and commit the result")
            return 1
        print("CHANGELOG.md: the line summary is what its sources give")
        return 0
    CHANGELOG.write_text(new, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

"""The release's changelog section carries every break of its line with a migration, and every
advisory id the line's sections name, as the Release page's reader reads them.

The Release page's notes are read from the tag's section alone (`notes()` of `front_pages.py`),
and a line released after prereleases keeps its entries under the prerelease headings, so the
section the release turns `[Unreleased]` into carries them only through the block
`line_summary.py` writes. These tests hold that block:

- it is what its sources give: regenerated from the line's prerelease sections and
  `docs/MIGRATION-0.9.md`, it equals what `CHANGELOG.md` carries, so it cannot drift;
- the notes of a tree whose `[Unreleased]` is renamed to the release, and of the tree as the
  release leaves it (its heading written, a new `[Unreleased]` above it, the manifest at the next
  patch or the next minor's prerelease, the line read from the block and never the manifest),
  carry every breaking entry of the line's prerelease sections by its heading's text, each with a
  migration that is not empty, every row of the migration page's tables 1, 2 and 4 (pointed at or
  restated), and every advisory id the sections name, under the reader's body bound and with no
  migration line cut;
- planted: a breaking entry of a dated section missing from the block is refused, a migration
  missing is refused, and an entry added under `[Unreleased]` beside the block leaves it held
  (the fixes that land at the release add their own entries there).

The reader itself is asked (`front_pages.notes`, `section`, `entries`); no test reaches the
network: the notes are read with no published advisory (the block names the ids itself).
"""

import contextlib
import io
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

import front_pages as fp
import line_summary as ls

DATE = "2026-12-05"


class Source:
    """The notes' source: the tree's changelog at the tag, no hand notes, no advisory."""

    def __init__(self, changelog):
        self.changelog = changelog

    def tree(self, ref, path):
        return self.changelog if path == "CHANGELOG.md" else None

    def advisories(self):
        return []


def released(changelog, line):
    """The changelog as the release commit leaves it: `[Unreleased]` renamed to the release, or
    the changelog as it stands once the release's own heading is written (the release commit
    landed, a new `[Unreleased]` above it or not)."""
    if re.search(rf"^## \[{re.escape(line)}\]", changelog, re.M):
        return changelog
    renamed = changelog.replace("## [Unreleased]", f"## [{line}] - {DATE}", 1)
    if renamed == changelog:
        raise ValueError("the changelog has no `## [Unreleased]` heading")
    return renamed


def triple(version):
    return tuple(int(n) for n in re.split(r"[-+]", version, maxsplit=1)[0].split("."))


def tree_refusals(changelog, page, manifest):
    """What the held test refuses on a tree (its changelog, page and manifest). The line is the
    block's, never the manifest's: after the release the manifest moves on (`0.9.1`, `0.10.0-beta.1`)
    and the block stays its line's. The manifest is asked only that it has reached that line."""
    found = ls.located(changelog)
    if found is None:
        return ["CHANGELOG.md carries no line summary block"]
    line = found[2]
    out = []
    if triple(ls.version_of(manifest)) < triple(line):
        out.append(f"the block names the {line} line, which the manifest "
                   f"({ls.version_of(manifest)}) has not reached")
    return out + refusals(changelog, page, line)


def refusals(changelog, page, line):
    """Each way the release's notes would fail a caller moving from the line before, as text."""
    out = []
    if ls.located(changelog) is None:
        out.append("CHANGELOG.md carries no line summary block")
    elif ls.written(changelog, page, line) != changelog:
        out.append("the line summary is not what its sources give")
    text = released(changelog, line)
    body = fp.notes(Source(text), f"v{line}")
    bullets = {b[2:] for b in body.splitlines() if b.startswith("- ")}
    _, _, migrations = fp.entries(fp.section(text, line))
    migrated = {}
    for heading, said in migrations:
        said = said.removeprefix("Migration:").removeprefix("Migration.").strip()
        if said:
            migrated.setdefault(heading, []).append(said)
    for version in ls.prereleases(changelog, line):
        lines = fp.section(changelog, version)
        for heading, _ in ls.breaking_entries(lines):
            if heading not in bullets:
                out.append(f"[{version}] {heading}: not in the release's notes")
            elif not migrated.get(heading):
                out.append(f"[{version}] {heading}: no migration in the release's notes")
        for ghsa in sorted({g for t in lines for g in ls.GHSA.findall(t)}):
            if ghsa not in body:
                out.append(f"[{version}] {ghsa}: not in the release's notes")
    for table, count, *_ in ls.page_rows(page):
        name = f"table {table}, row {count}"
        if not re.search(rf"table {table}, rows? (?:\d+, )*{count}\b", body):
            out.append(f"{ls.PAGE_PATH} {name}: neither pointed at nor restated in the notes")
    if len(body) > fp.BODY_LIMIT:
        out.append(f"the notes are {len(body)} characters, above {fp.BODY_LIMIT}")
    if "more Migration line(s)" in body:
        out.append("the notes cut migration lines")
    return out


PAGE = """# Moving

## 1. Breaks a dependent meets

| # | Item | Written on 0.1.0 | rustc | Fix | Change | Met | After form |
|---|---|---|---|---|---|---|---|
| 1 | `Door::open` | `d.open()` | E0308 | add `?` | #5 | 2 of 2 | `t.rs` |
| 2 | `Gate::shut` | `g.shut(x)` | E0061 | pass `y` | #9 | 1 of 2 | `t.rs` |

## 2. Breaks no listed dependent meets

| Item | rustc | Fix | Change | After form |
|---|---|---|---|---|
| `Lock::key` | E0425 | use `Lock::code` | #11 | `t.rs` |

## 3. Deprecations

None.

## 4. Answers that change with no compile error

| What changed | For which input | To keep the old answer | Change |
|---|---|---|---|
| `Bell::ring` rings twice | any | none | #12 |
"""

CHANGELOG = """# Changelog

## [Unreleased]

### CI: a late job

## [0.2.0-beta.2] - 2026-02-02

### Changed (breaking): `Door::open` answers a `Result` (#5)

BREAKING: `open()` returns `Result<T>`.

Migration: `d.open()` becomes `d.open()?`.

### Security: a reader refuses a trailing byte (GHSA-2222-3333-4444)

### Fixed: a quiet fix (#6)

## [0.1.1] - 2026-02-01

### Changed (breaking): the older line's break (#7)

Migration: none.

## [0.2.0-beta.1] - 2026-01-15

The section's opening paragraph names GHSA-5555-6666-7777.

### Added: a door (#8)

### Changed (breaking): `Gate::shut` takes a reason (#9)

Migration: `g.shut(x)` becomes `g.shut(x, y)`.

## [0.1.0] - 2026-01-01

### Added: the crate
"""


def generated(changelog=CHANGELOG, page=PAGE):
    return ls.written(changelog, page, "0.2.0")


def without(text, heading):
    """The text less the `### ` heading's entry inside the block (its lines to the next `### `
    or the end marker)."""
    lines = text.splitlines()
    start = lines.index(f"### {heading}")
    end = next(i for i in range(start + 1, len(lines))
               if lines[i].startswith("### ") or lines[i] == ls.END)
    return "\n".join(lines[:start] + lines[end:]) + "\n"


class LineSummary(unittest.TestCase):
    def test_the_block_is_what_its_sources_give(self):
        changelog = ls.CHANGELOG.read_text(encoding="utf-8")
        page = ls.PAGE.read_text(encoding="utf-8")
        line = ls.line_of(ls.MANIFEST.read_text(encoding="utf-8"))
        self.assertIsNotNone(ls.located(changelog), "CHANGELOG.md carries no line summary block")
        self.assertEqual(
            ls.written(changelog, page, line), changelog,
            "the line summary is not what its sources give: run "
            "`python3 -B .github/scripts/line_summary.py` and commit CHANGELOG.md")

    def test_the_release_notes_carry_every_break_migration_row_and_advisory_of_the_line(self):
        changelog = ls.CHANGELOG.read_text(encoding="utf-8")
        page = ls.PAGE.read_text(encoding="utf-8")
        found = tree_refusals(changelog, page, ls.MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(found, [], "\n".join(found))
        line = ls.located(changelog)[2]
        # the line names breaks and advisories, so the test reads something
        breaks = sum(len(ls.breaking_entries(fp.section(changelog, v)))
                     for v in ls.prereleases(changelog, line))
        self.assertGreater(breaks, 0)
        self.assertGreater(len(ls.page_rows(page)), 0)

    def test_the_planted_block_is_held_and_its_notes_carry_the_line(self):
        text = generated()
        self.assertEqual(refusals(text, PAGE, "0.2.0"), [])
        block = text.splitlines()
        start, end, line = ls.located(text)
        self.assertEqual(line, "0.2.0")
        heads = [t for t in block[start:end] if t.startswith("### ")]
        self.assertEqual(heads, [
            "### Summary: the 0.2.0 line's 4 breaking changes from the 0.1 line lead this "
            f"section, each with its migration; [{ls.PAGE_PATH}]({ls.PAGE_URL}) has each with its "
            "compile error and its fix",
            # ordered by the page's rows: table 1 row 1, then row 2
            "### Changed (breaking): `Door::open` answers a `Result` (#5)",
            "### Changed (breaking): `Gate::shut` takes a reason (#9)",
            # the page's rows no entry points at, restated with the row's fix
            "### Changed (breaking): `Lock::key` (#11)",
            "### Changed (breaking): `Bell::ring` rings twice (#12)",
            "### Security: the line carries the fix for GHSA-2222-3333-4444 (`[0.2.0-beta.2]`, "
            "its entry: Security: a reader refuses a trailing byte (GHSA-2222-3333-4444))",
            "### Security: the line carries the fix for GHSA-5555-6666-7777 (`[0.2.0-beta.1]`, "
            "the section's opening paragraph names it)",
            "### Summary: the 0.2.0 line's 5 entries in its 2 prerelease sections: 2 breaking, "
            "restated above, and 1 Added, 1 Fixed, 1 Security; each stands in full in its section "
            "below (`[0.2.0-beta.1]` to `[0.2.0-beta.2]`)",
        ])
        self.assertIn("Migration: `d.open()` becomes `d.open()?`. (Restated from "
                      f"`[0.2.0-beta.2]`; the rows of {ls.PAGE_PATH} that name its items: "
                      "table 1, row 1.)", text)
        self.assertIn("Migration: the answer changes with no compile error; to keep the old "
                      f"answer: none. (From {ls.PAGE_PATH}: table 4, row 1.)", text)
        # the older line's break is not the line's
        self.assertNotIn("the older line's break", "\n".join(block[start:end]))
        # the block is written once: a second run changes no byte
        self.assertEqual(generated(text), text)

    def test_a_breaking_entry_of_a_dated_section_missing_from_the_block_is_refused(self):
        text = without(generated(), "Changed (breaking): `Gate::shut` takes a reason (#9)")
        self.assertEqual(refusals(text, PAGE, "0.2.0"), [
            "the line summary is not what its sources give",
            "[0.2.0-beta.1] Changed (breaking): `Gate::shut` takes a reason (#9): not in the "
            "release's notes",
            # its row of the page lost its pointer with it
            f"{ls.PAGE_PATH} table 1, row 2: neither pointed at nor restated in the notes",
        ])
        # a break added to a dated section after the block was written is refused too
        added = generated().replace(
            "### Fixed: a quiet fix (#6)",
            "### Fixed (breaking): a loud fix (#6)\n\nMigration: call `quiet()`.")
        self.assertEqual(refusals(added, PAGE, "0.2.0"), [
            "the line summary is not what its sources give",
            "[0.2.0-beta.2] Fixed (breaking): a loud fix (#6): not in the release's notes",
        ])
        # an advisory id the block lost is refused
        lost = without(generated(), "Security: the line carries the fix for GHSA-5555-6666-7777 "
                       "(`[0.2.0-beta.1]`, the section's opening paragraph names it)")
        self.assertEqual(refusals(lost, PAGE, "0.2.0"), [
            "the line summary is not what its sources give",
            "[0.2.0-beta.1] GHSA-5555-6666-7777: not in the release's notes",
        ])
        # no block at all: the notes carry the late entry alone
        self.assertEqual(refusals(CHANGELOG, PAGE, "0.2.0")[:3], [
            "CHANGELOG.md carries no line summary block",
            "[0.2.0-beta.2] Changed (breaking): `Door::open` answers a `Result` (#5): not in the "
            "release's notes",
            "[0.2.0-beta.2] GHSA-2222-3333-4444: not in the release's notes",
        ])

    def test_a_migration_missing_is_refused(self):
        text = generated()
        lines = text.splitlines()
        at = lines.index("### Changed (breaking): `Door::open` answers a `Result` (#5)")
        self.assertTrue(lines[at + 2].startswith("Migration: "))
        del lines[at + 1:at + 3]
        unmigrated = "\n".join(lines) + "\n"
        self.assertEqual(refusals(unmigrated, PAGE, "0.2.0"), [
            "the line summary is not what its sources give",
            "[0.2.0-beta.2] Changed (breaking): `Door::open` answers a `Result` (#5): no "
            "migration in the release's notes",
            # the row's pointer stood in the migration
            f"{ls.PAGE_PATH} table 1, row 1: neither pointed at nor restated in the notes",
        ])
        # a page row whose pointer is lost is refused
        unpointed = text.replace("that name its items: table 1, row 2.", "x.")
        self.assertIn(f"{ls.PAGE_PATH} table 1, row 2: neither pointed at nor restated in the "
                      "notes", refusals(unpointed, PAGE, "0.2.0"))

    def test_an_entry_added_under_unreleased_beside_the_block_leaves_it_held(self):
        text = generated()
        # the fixes that land at the release add their entries under [Unreleased], a break among
        # them: the block covers the dated sections, the new entry is the section's own
        added = text.replace(
            "### CI: a late job",
            "### Fixed (breaking): a release-day fix (#20)\n\n"
            "Migration: pass `z`.\n\n### CI: a late job")
        self.assertEqual(refusals(added, PAGE, "0.2.0"), [])
        self.assertEqual(generated(added), added)
        body = fp.notes(Source(released(added, "0.2.0")), "v0.2.0")
        self.assertIn("- Fixed (breaking): a release-day fix (#20)", body)
        self.assertIn("- (#20) Migration: pass `z`.", body)
        # the breaks lead the notes: the block's summary and breaks before the late entries
        listed = [b for b in body.splitlines() if b.startswith("- ")]
        self.assertTrue(listed[1].startswith("- Changed (breaking): `Door::open`"))
        # an entry added above the block, too
        above = text.replace("## [Unreleased]\n",
                             "## [Unreleased]\n\n### Fixed: an earlier late fix (#21)\n", 1)
        self.assertEqual(refusals(above, PAGE, "0.2.0"), [])

    def test_the_block_is_inserted_after_the_unreleased_heading_when_absent(self):
        text = generated()
        self.assertTrue(text.startswith(
            "# Changelog\n\n## [Unreleased]\n\n<!-- line-summary 0.2.0 begin: "))
        self.assertIn(f"{ls.END}\n\n### CI: a late job\n", text)
        with self.assertRaises(ValueError):
            ls.written("# Changelog\n\n## [0.1.0]\n", PAGE, "0.2.0")
        with self.assertRaises(ValueError):
            ls.located("<!-- line-summary 0.2.0 begin: x -->\n### A: b\n")

    def test_the_block_writes_no_long_dash_of_its_own(self):
        text = generated(CHANGELOG.replace("a reader refuses a trailing byte",
                                           "a reader \u2014 refuses a trailing byte"))
        start, end, _ = ls.located(text)
        block = "\n".join(text.splitlines()[start:end])
        self.assertIn("its entry: Security: a reader: refuses a trailing byte", block)
        self.assertNotIn("\u2014", block)
        changelog = ls.CHANGELOG.read_text(encoding="utf-8")
        start, end, _ = ls.located(changelog)
        rows = changelog.splitlines()[start:end]
        self.assertEqual([r for r in rows if "\u2014" in r or "\u2013" in r], [])

    def test_the_page_rows_are_read_by_table_and_number(self):
        self.assertEqual([(t, c, item, fix, n) for t, c, item, fix, n in ls.page_rows(PAGE)], [
            ("1", 1, "`Door::open`", "add `?`", {"#5"}),
            ("1", 2, "`Gate::shut`", "pass `y`", {"#9"}),
            ("2", 1, "`Lock::key`", "use `Lock::code`", {"#11"}),
            ("4", 1, "`Bell::ring` rings twice", "none", {"#12"}),
        ])
        # a `|` inside a code span of a cell is the cell's text
        self.assertEqual(ls.cells("| a | `x \\| y` | b |"), ["a", "`x | y`", "b"])
        page = ls.PAGE.read_text(encoding="utf-8")
        tables = [t for t, *_ in ls.page_rows(page)]
        self.assertEqual(tables, sorted(tables))
        self.assertEqual({"1", "2", "4"}, set(tables))

    def test_the_release_commit_and_the_line_after_it_leave_the_block_held(self):
        text = generated()
        # (a) the release commit: `[Unreleased]` renamed to the release's heading, a date beside it
        release = text.replace("## [Unreleased]", f"## [0.2.0] - {DATE}", 1)
        # (b) the same with a new empty `[Unreleased]` above it
        after = release.replace(f"## [0.2.0] - {DATE}", f"## [Unreleased]\n\n## [0.2.0] - {DATE}", 1)
        for name, changelog, version in [
                ("(a) the release", release, "0.2.0"),
                ("(b) a new [Unreleased] above it", after, "0.2.0"),
                ("(c) the next patch", after, "0.2.1"),
                ("(d) the next minor's prerelease", after, "0.3.0-beta.1")]:
            with self.subTest(name):
                manifest = f'[package]\nname = "x"\nversion = "{version}"\n'
                self.assertEqual(tree_refusals(changelog, PAGE, manifest), [])
                self.assertEqual(generated(changelog), changelog)
        # the tree's own changelog, after its release and with the manifest moved on
        real = ls.CHANGELOG.read_text(encoding="utf-8")
        page = ls.PAGE.read_text(encoding="utf-8")
        line = ls.located(real)[2]
        # the release commit keeps an empty `[Unreleased]` above the release's heading (as every
        # release commit of this changelog has); a tree already released is read as it stands
        cut = real if re.search(rf"^## \[{re.escape(line)}\]", real, re.M) else real.replace(
            "## [Unreleased]", f"## [Unreleased]\n\n## [{line}] - {DATE}", 1)
        major, minor, patch = triple(line)
        for version in [line, f"{major}.{minor}.{patch + 1}", f"{major}.{minor + 1}.0-beta.1"]:
            with self.subTest(f"the tree at {version}"):
                manifest = f'[package]\nname = "x"\nversion = "{version}"\n'
                found = tree_refusals(cut, page, manifest)
                self.assertEqual(found, [], f"{len(found)} refusals: " + "\n".join(found[:3]))
        # a manifest behind the block's line is refused
        self.assertEqual(tree_refusals(text, PAGE, '[package]\nversion = "0.1.9"\n'), [
            "the block names the 0.2.0 line, which the manifest (0.1.9) has not reached"])

    def test_a_stable_heading_of_the_line_is_not_one_of_its_prereleases(self):
        planted = CHANGELOG.replace(
            "## [0.2.0-beta.2]",
            "## [0.2.0] - 2026-03-01\n\n### Changed (breaking): the release's own (#30)\n\n"
            "Migration: none.\n\n## [0.2.0-beta.2]", 1)
        self.assertEqual(ls.prereleases(planted, "0.2.0"), ["0.2.0-beta.2", "0.2.0-beta.1"])
        self.assertEqual(ls.prereleases(planted, "0.2"), [])

    def test_an_advisory_named_by_a_security_entry_is_placed_there_over_any_other_entry(self):
        planted = CHANGELOG.replace(
            "### Fixed: a quiet fix (#6)",
            "### Fixed: a quiet fix (#6)\n\nSee GHSA-5555-6666-7777.\n\n"
            "### Security: another (#13)\n\nThe fix of GHSA-5555-6666-7777.", 1)
        text = generated(planted)
        start, end, _ = ls.located(text)
        heads = [t for t in text.splitlines()[start:end]
                 if t.startswith("### Security: the line carries the fix for GHSA-5555")]
        self.assertEqual(heads, ["### Security: the line carries the fix for GHSA-5555-6666-7777 "
                                 "(`[0.2.0-beta.2]`, its entry: Security: another (#13))"])

    def test_the_check_path_refuses_a_stale_block_and_passes_a_written_one(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            paths = {"CHANGELOG": root / "CHANGELOG.md", "PAGE": root / "page.md",
                     "MANIFEST": root / "Cargo.toml"}
            paths["CHANGELOG"].write_text(CHANGELOG, encoding="utf-8")
            paths["PAGE"].write_text(PAGE, encoding="utf-8")
            paths["MANIFEST"].write_text('[package]\nversion = "0.2.0-beta.3"\n', encoding="utf-8")
            with mock.patch.multiple(ls, **paths), \
                    contextlib.redirect_stdout(io.StringIO()) as said:
                self.assertEqual(ls.main(["--check"]), 1)
                self.assertEqual(paths["CHANGELOG"].read_text(encoding="utf-8"), CHANGELOG)
                self.assertEqual(ls.main([]), 0)
                self.assertEqual(paths["CHANGELOG"].read_text(encoding="utf-8"), generated())
                self.assertEqual(ls.main(["--check"]), 0)
            self.assertIn("is not what its sources give", said.getvalue())
        # and on the tree itself
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ls.main(["--check"]), 0)

    def test_the_line_is_the_manifests_version_less_its_prerelease_and_names_the_line_before(self):
        self.assertEqual(ls.line_before("0.9.0"), "0.8")
        self.assertEqual(ls.line_before("0.10.3"), "0.9")
        self.assertEqual(ls.line_before("2.0.0"), "1.x")
        self.assertEqual(ls.line_of('[package]\nname = "x"\nversion = "0.2.0-beta.3"\n'), "0.2.0")
        self.assertEqual(ls.line_of('[package]\nversion = "1.4.2"\n'), "1.4.2")
        self.assertEqual(ls.prereleases(CHANGELOG, "0.2.0"), ["0.2.0-beta.2", "0.2.0-beta.1"])


if __name__ == "__main__":
    unittest.main()

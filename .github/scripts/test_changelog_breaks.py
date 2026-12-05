"""Every breaking entry of the changelog's line in progress carries a migration the release
notes read, and no break stands under a heading that does not say so.

The Release page's notes take a break's migration from the changelog by one reader,
`entries()` of `front_pages.py`: a paragraph holding `Migration:`, or a bullet opening
`- Migration.`, under a heading that is not a `### Notes` heading. A migration written in
another form (`**Migration.**`, `- **Migration.**`, `Migration (...)`, or a `Migration:`
paragraph left under the entry's `### Notes` heading) is not read, so the release's notes
would carry the break without its migration. The notes name a break by its heading, so a
`BREAKING` line under a heading that does not say `(breaking)` reaches them as no break.

The sections read are `[Unreleased]` and every dated section of the line in progress.
Between releases an entry is a file of its own under `changelog.d/` and `CHANGELOG.md`'s
`[Unreleased]` holds none, so the text read is the assembled one (`assembled()` of
`changelog_fragments.py`: the file with its `[Unreleased]` as the fragments give it), and a
break written in a fragment is judged as one written in the file was. The manifest's version
less its prerelease (`0.9.0-beta.12` is the line `0.9.0`) names the line in progress, and
each `## [<line>]` or `## [<line>-...]` heading is one of its sections, so a version commit
that moves the entries under a dated heading leaves them read. The older line's sections,
interleaved with these by date, are not read. A section with no breaking entry passes.
While the manifest's version carries a prerelease part, the line must name at least one dated
section (a prerelease is released under its own dated heading, so a test that finds none reads
`[Unreleased]` alone); a stable version's line has no such floor (a patch release has no dated
prerelease section). The test asks the reader itself, entry by entry, on the repository's `CHANGELOG.md`, and on
planted changelogs. No test reaches the network.
"""

from pathlib import Path
import re
import tempfile
import unittest

import changelog_fragments as cf
import front_pages as fp

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "Cargo.toml"

# a line that opens with `BREAKING`, as a paragraph, a bullet or a bold label writes it
BREAKING_LINE = re.compile(r"\s*(- )?(\*\*Migration\.\*\* )?(\*\*)?BREAKING\b")


def version_of(manifest):
    """The `[package]` table's version, as written."""
    match = re.search(r'^\[package\]$(?:(?!^\[).)*?^version\s*=\s*"([^"]+)"', manifest, re.M | re.S)
    if match is None:
        raise ValueError("the manifest's `[package]` table names no version")
    return match.group(1)


def line_of(manifest):
    """The release line in progress: the `[package]` version less its prerelease and build."""
    return re.split(r"[-+]", version_of(manifest), maxsplit=1)[0]


def floor_refusal(changelog, manifest):
    """The refusal when the manifest's version carries a prerelease part and the changelog names
    no dated section of its line (the test would read `[Unreleased]` alone), else `None`; a
    stable version's line has no floor."""
    version = version_of(manifest).split("+", 1)[0]
    if "-" not in version:
        return None
    line = line_of(manifest)
    if len(sections_of_the_line(changelog, line)) > 1:
        return None
    return (f"CHANGELOG.md has no `## [{line}...]` heading while the manifest's version is "
            f"{version}: the test reads [Unreleased] alone")


def sections_of_the_line(changelog, line):
    """`Unreleased`, then every dated section of `line` in the changelog's order."""
    out = ["Unreleased"]
    for version in re.findall(r"^## \[([^\]]+)\]", changelog, re.M):
        if version == line or version.startswith(line + "-"):
            out.append(version)
    return out


def breaking_entries(lines):
    """(heading, lines) of each `### ` heading saying `(breaking)`, its lines up to the next
    `### ` heading (its own `### Notes` headings are a heading of their own, as the reader
    reads them)."""
    out, current = [], None
    for line in lines:
        if line.startswith("### "):
            current = [line] if "(breaking)" in line else None
            if current is not None:
                out.append((line[4:].strip(), current))
        elif current is not None:
            current.append(line)
    return out


def unmigrated(changelog, version="Unreleased"):
    """The breaking headings of `version`'s section for which the reader returns no migration,
    or only an empty one."""
    missing = []
    for heading, lines in breaking_entries(fp.section(changelog, version)):
        _, _, migrations = fp.entries(lines)
        if not any(text.removeprefix("Migration:").removeprefix("Migration.").strip()
                   for _, text in migrations):
            missing.append(heading)
    return missing


def breaks_under_other_headings(changelog, version="Unreleased"):
    """The headings of `version`'s section that do not say `(breaking)`, are not a `Notes`
    heading, and hold a line opening `BREAKING` (a break the notes would not call one)."""
    found, heading = [], None
    for line in fp.section(changelog, version):
        if line.startswith("### "):
            heading = line[4:].strip()
            continue
        if heading is None or "(breaking)" in heading or heading.startswith("Notes"):
            continue
        if BREAKING_LINE.match(line) and heading not in found:
            found.append(heading)
    return found


def judge(changelog, line):
    """(the breaking entries read, the unmigrated ones, the unmarked breaks), each a list of
    `[section] heading` over the line's sections."""
    read, missing, unmarked = [], [], []
    for version in sections_of_the_line(changelog, line):
        read += [f"[{version}] {h}" for h, _ in breaking_entries(fp.section(changelog, version))]
        missing += [f"[{version}] {h}" for h in unmigrated(changelog, version)]
        unmarked += [f"[{version}] {h}" for h in breaks_under_other_headings(changelog, version)]
    return read, missing, unmarked


PLANTED = """# Changelog

## [Unreleased]

### Changed (breaking): a door answers a `Result` (#1)

BREAKING: `door()` returns `Result<T>`.

**Migration.** `door()` becomes `door()?`.

### Changed (breaking): another door answers a `Result` (#2)

BREAKING: `other()` returns `Result<T>`.

Migration: `other()` becomes `other()?`.

### Changed (breaking): a third door's migration stood under its parity note (#3)

BREAKING: `third()` returns `Result<T>`.

### Notes: cross-SDK parity

Migration: `third()` becomes `third()?`.

## [0.1.0] - 2026-01-01

### Added: the crate
"""

# a version commit has moved every entry under its dated heading: `[Unreleased]` is empty, the
# line's prerelease holds a break written in the form, its earlier prerelease one written in the
# bold form, and the older line's patch between them holds a bold-form break that is not read
RELEASED = """# Changelog

## [Unreleased]

## [0.2.0-beta.2] - 2026-02-02

### Changed (breaking): a door answers a `Result` (#5)

BREAKING: `door()` returns `Result<T>`.

Migration: `door()` becomes `door()?`.

## [0.1.1] - 2026-02-01

### Changed (breaking): the older line's break, written in the bold form (#6)

BREAKING: `old()` returns `Result<T>`.

**Migration.** `old()` becomes `old()?`.

## [0.2.0-beta.1] - 2026-01-15

### Changed (breaking): an earlier prerelease's break, written in the bold form (#7)

BREAKING: `early()` returns `Result<T>`.

**Migration.** `early()` becomes `early()?`.

## [0.1.0] - 2026-01-01

### Added: the crate
"""

UNMARKED = """# Changelog

## [Unreleased]

### Fixed: x (#4)

BREAKING: y.

Migration: z.

### Changed (breaking): a door answers a `Result` (#1)

BREAKING: `door()` returns `Result<T>`.

Migration: `door()` becomes `door()?`.

### Notes: cross-SDK parity

BREAKING: the reference's own break, quoted.

### Fixed: a bullet's break (#8)

- BREAKING: `w()` refuses an empty text.

Migration: pass a text.

### Docs: a guide's break (#9)

BREAKING: the guide's door `v()` is renamed.

Migration: call `u()`.

## [0.1.0] - 2026-01-01

### Added: the crate
"""


def tree_text():
    """The repository's changelog as a reader of `[Unreleased]` reads it: the file, with the
    fragments of `changelog.d/` under that heading."""
    return cf.assembled(ROOT)


def planted(text):
    with tempfile.TemporaryDirectory(prefix="changelog-breaks-") as folder:
        path = Path(folder) / "CHANGELOG.md"
        path.write_text(text, encoding="utf-8")
        return path.read_text(encoding="utf-8")


class ChangelogBreaks(unittest.TestCase):
    def test_every_breaking_entry_of_the_line_carries_a_migration_the_notes_read(self):
        text = tree_text()
        line = line_of(MANIFEST.read_text(encoding="utf-8"))
        # a section with no breaking entry passes: a version commit leaves [Unreleased] empty
        # and a patch carries none (the planted tests show the reader is asked)
        self.assertIsNone(floor_refusal(text, MANIFEST.read_text(encoding="utf-8")))
        read, missing, _ = judge(text, line)
        self.assertEqual(
            missing, [],
            f"{len(missing)} of {len(read)} breaking entries of the {line} line carry no migration "
            "the release notes read (write it as a `Migration:` paragraph under the entry, "
            "ahead of its `### Notes` heading):\n" + "\n".join(f"  {h}" for h in missing))

    def test_no_breaking_line_stands_under_a_heading_that_does_not_say_breaking(self):
        text = tree_text()
        line = line_of(MANIFEST.read_text(encoding="utf-8"))
        _, _, unmarked = judge(text, line)
        self.assertEqual(
            unmarked, [],
            "a `BREAKING` line under a heading that does not say `(breaking)`: the notes would "
            "not call it a break (keep the kind word, add `(breaking)`):\n"
            + "\n".join(f"  {h}" for h in unmarked))

    def test_a_break_written_in_a_fragment_is_read_as_one_written_in_the_file(self):
        # the tree's own fragments are part of the text judged
        text = tree_text()
        for name, fragment in cf.fragments(ROOT):
            self.assertIn(fragment.split("\n", 1)[0], fp.section(text, "Unreleased"), name)
        # planted: [Unreleased] empty in the file, a fragment holding a break in the bold form
        with tempfile.TemporaryDirectory(prefix="changelog-breaks-") as folder:
            root = Path(folder)
            (root / "CHANGELOG.md").write_text(RELEASED.replace(
                "**Migration.** `early()`", "Migration: `early()`"), encoding="utf-8")
            self.assertEqual(judge(cf.assembled(root), "0.2.0")[1:], ([], []))
            (root / cf.FOLDER).mkdir()
            (root / cf.FOLDER / "20260301T000000Z-a-door.md").write_text(
                "### Changed (breaking): a door answers a `Result` (#1)\n\n"
                "BREAKING: `door()` returns `Result<T>`.\n\n**Migration.** `door()` becomes `door()?`.\n",
                encoding="utf-8")
            (root / cf.FOLDER / "20260302T000000Z-a-fix.md").write_text(
                "### Fixed: x (#4)\n\nBREAKING: y.\n\nMigration: z.\n", encoding="utf-8")
            read, missing, unmarked = judge(cf.assembled(root), "0.2.0")
            self.assertIn("[Unreleased] Changed (breaking): a door answers a `Result` (#1)", read)
            self.assertEqual(missing, ["[Unreleased] Changed (breaking): a door answers a `Result` (#1)"])
            self.assertEqual(unmarked, ["[Unreleased] Fixed: x (#4)"])
            # the file alone, as the test read it before, holds neither
            self.assertEqual(judge((root / "CHANGELOG.md").read_text(encoding="utf-8"), "0.2.0")[1:], ([], []))

    def test_a_migration_in_the_bold_form_or_under_the_notes_is_refused(self):
        missing = unmigrated(planted(PLANTED))
        self.assertEqual(missing, [
            "Changed (breaking): a door answers a `Result` (#1)",
            "Changed (breaking): a third door's migration stood under its parity note (#3)",
        ])

    def test_an_empty_unreleased_passes_and_the_lines_dated_sections_are_read(self):
        text = planted(RELEASED)
        self.assertEqual(sections_of_the_line(text, "0.2.0"),
                         ["Unreleased", "0.2.0-beta.2", "0.2.0-beta.1"])
        read, missing, unmarked = judge(text, "0.2.0")
        self.assertEqual(read, [
            "[0.2.0-beta.2] Changed (breaking): a door answers a `Result` (#5)",
            "[0.2.0-beta.1] Changed (breaking): an earlier prerelease's break, written in the bold form (#7)",
        ])
        # the line's earlier prerelease is read; the older line's patch is not
        self.assertEqual(missing, [
            "[0.2.0-beta.1] Changed (breaking): an earlier prerelease's break, written in the bold form (#7)",
        ])
        self.assertEqual(unmarked, [])
        # with the bold form mended, the empty [Unreleased] passes
        mended = text.replace("**Migration.** `early()`", "Migration: `early()`")
        self.assertEqual(judge(mended, "0.2.0")[1], [])
        # the line's released section is read too
        self.assertIn("0.2.0", sections_of_the_line(
            "## [Unreleased]\n\n## [0.2.0] - 2026-03-01\n\n## [0.1.0]\n", "0.2.0"))

    def test_a_break_under_a_heading_that_does_not_say_so_is_refused_and_named(self):
        self.assertEqual(breaks_under_other_headings(planted(UNMARKED)), [
            "Fixed: x (#4)",
            "Fixed: a bullet's break (#8)",
            "Docs: a guide's break (#9)",
        ])

    def test_a_prerelease_line_with_no_dated_section_is_refused_and_a_stable_line_passes(self):
        text = planted(UNMARKED)
        # a prerelease manifest whose line names no dated section: the test would read
        # [Unreleased] alone
        self.assertEqual(
            floor_refusal(text, '[package]\nversion = "0.2.0-beta.1"\n'),
            "CHANGELOG.md has no `## [0.2.0...]` heading while the manifest's version is "
            "0.2.0-beta.1: the test reads [Unreleased] alone")
        # a stable manifest with no dated section of its line passes (a patch release)
        self.assertIsNone(floor_refusal(text, '[package]\nversion = "0.2.1"\n'))
        # a prerelease manifest whose line names a dated section passes
        self.assertIsNone(floor_refusal(planted(RELEASED), '[package]\nversion = "0.2.0-beta.3"\n'))

    def test_the_line_is_the_manifests_version_less_its_prerelease(self):
        self.assertEqual(line_of(MANIFEST.read_text(encoding="utf-8")),
                         re.search(r'^version = "(\d+\.\d+\.\d+)', MANIFEST.read_text(encoding="utf-8"),
                                   re.M).group(1))
        manifest = ('[package]\nname = "x"\nversion = "0.2.0-beta.3"\n\n'
                    '[dependencies]\ny = { version = "0.3" }\n')
        self.assertEqual(line_of(manifest), "0.2.0")
        self.assertEqual(line_of('[package]\nversion = "1.4.2"\n'), "1.4.2")
        with self.assertRaises(ValueError):
            line_of('[package]\nname = "x"\n\n[dependencies]\nversion = "0.3"\n')


if __name__ == "__main__":
    unittest.main()

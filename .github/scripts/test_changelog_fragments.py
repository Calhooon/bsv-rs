"""The changelog's fragments (`changelog_fragments.py`): one file a change under `changelog.d/`,
checked on every pull request and folded into `CHANGELOG.md` by the release commit.

Held here, on planted trees in a scratch folder and on the repository's own tree:

- a fragment that does not parse as an entry, one that does not open with a `### ` heading, one
  holding a second entry's heading or a `## ` heading, a bare kind heading with two bullets,
  one not ended by exactly one newline, a
  file not named in the form, a folder named in it and a stamp that is no date and time of the
  calendar are each refused by name, one line a fault;
- text under `[Unreleased]` beside the generated block is refused with its line (a long line
  cut to 80 characters), and the block alone passes;
- two fragments are assembled by stamp, the newest ahead, whatever their slugs, behind the
  generated block, and two of one stamp by slug whatever order the folder lists them in;
- a fold writes the section, deletes the fragments and leaves `--check` clean, the section read
  back by the Release page's reader; a refused fold leaves the tree as it was;
- a release cut without the fold (the manifest's version with no section, or an empty one) is
  refused;
- a new fragment's name is stamped with the time in UTC;
- the folder's own file (`changelog.d/README.md`) is no fragment: not refused, not assembled,
  left by the fold; a folder of that name is refused as any other;
- the repository's tree passes, and its assembled text holds every fragment;
- the repository's tree folded on a scratch copy, with a version and a date of the test's own,
  passes every checker of the plan step that reads the tree's documents: the guides, links,
  rows, fragments and public surface checks, and the tests of the front pages, the guides
  check, the links check, the breaks' reader, the line summary and the rows' writer.

No test reaches the network.
"""

import contextlib
from datetime import datetime, timezone
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import changelog_fragments as cf
import guides_check
import front_pages as fp

CHANGELOG = """# Changelog

## [Unreleased]

## [0.1.0] - 2026-01-01

### Added: the crate (#1)

The crate.
"""

MANIFEST = '[package]\nname = "x"\nversion = "0.1.0"\n'

BLOCK = ("<!-- line-summary 0.2.0 begin: written by .github/scripts/line_summary.py from the "
         "0.2.0 prerelease sections below and docs/MIGRATION-0.9.md; do not edit by hand -->\n\n"
         "### Summary: the 0.2.0 line\n\n<!-- line-summary end -->\n")

OLDER = "20260102T030405Z-zeta-older.md"
NEWER = "20260203T040506Z-alpha-newer.md"
ENTRY_OLDER = "### Fixed: the older change (#2)\n\nWhat was wrong and what changed.\n\nMigration: none.\n"
ENTRY_NEWER = ("### Changed (breaking): the newer change (#3)\n\nBREAKING: a door answers a `Result`.\n\n"
               "Migration: `door()` becomes `door()?`.\n\n### Notes: cross-SDK parity (#3)\n\nNone moves.\n")


class Tree:
    """A planted tree: a changelog, a manifest and the fragments given."""

    def __init__(self, fragments=None, changelog=CHANGELOG, manifest=MANIFEST):
        self.scratch = tempfile.TemporaryDirectory(prefix="changelog-fragments-")
        self.root = Path(self.scratch.name)
        (self.root / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
        (self.root / "Cargo.toml").write_text(manifest, encoding="utf-8")
        for name, text in (fragments or {}).items():
            self.write(name, text)

    def write(self, name, text):
        folder = self.root / cf.FOLDER
        folder.mkdir(exist_ok=True)
        if isinstance(text, bytes):
            (folder / name).write_bytes(text)
        else:
            (folder / name).write_text(text, encoding="utf-8")

    def changelog(self):
        return (self.root / "CHANGELOG.md").read_text(encoding="utf-8")

    def names(self):
        folder = self.root / cf.FOLDER
        return sorted(p.name for p in folder.iterdir()) if folder.is_dir() else []

    def run(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cf.main(list(argv), self.root)
        return code, out.getvalue()

    def close(self):
        self.scratch.cleanup()


class ChangelogFragments(unittest.TestCase):
    def tree(self, *args, **kwargs):
        tree = Tree(*args, **kwargs)
        self.addCleanup(tree.close)
        return tree

    def test_a_fragment_that_does_not_parse_as_an_entry_is_refused_by_name(self):
        for text, why in [
            ("### Fixed: a heading and nothing under it (#4)\n", "a heading alone"),
            ("### Fixed\n\nA bare kind heading with a paragraph and no bullet.\n", "a bare kind, no bullet"),
            (b"### Fixed: a text that is not UTF-8 (#4)\n\n\xff\xfe\n", "not UTF-8"),
        ]:
            with self.subTest(why):
                tree = self.tree({OLDER: text})
                code, out = tree.run("--check")
                self.assertEqual(code, 1, out)
                self.assertEqual(len(out.splitlines()), 1, out)
                self.assertTrue(out.startswith(f"changelog.d/{OLDER}: "), out)
                self.assertTrue("does not parse as an entry" in out or "not UTF-8" in out, out)
        # a text that is not UTF-8 is refused, and left out of the assembled text beside an entry
        tree = self.tree({OLDER: b"### Fixed: a text that is not UTF-8 (#4)\n\n\xff\xfe\n", NEWER: ENTRY_NEWER})
        self.assertEqual(tree.run("assemble"), (0, "\n" + ENTRY_NEWER + "\n"))
        self.assertEqual(cf.assembled(tree.root), CHANGELOG.replace(
            "## [Unreleased]\n\n", "## [Unreleased]\n\n" + ENTRY_NEWER + "\n"))
        # the same heading with its text is an entry
        tree = self.tree({OLDER: ENTRY_OLDER})
        self.assertEqual(tree.run("--check")[0], 0)

    def test_a_fragment_without_a_heading_on_its_opening_line_is_refused(self):
        for text in [
            "What was wrong and what changed, with no heading.\n",
            "\n### Fixed: a blank line ahead of the heading (#4)\n\nText.\n",
            "## [0.3.0] - 2026-03-03\n\n### Fixed: a section, not an entry (#4)\n\nText.\n",
            "#### Fixed: a deeper heading (#4)\n\nText.\n",
            "### \n\nText.\n",
        ]:
            with self.subTest(text[:30]):
                tree = self.tree({OLDER: text})
                code, out = tree.run("--check")
                self.assertEqual(code, 1, out)
                self.assertIn(f"changelog.d/{OLDER}: does not open with a `### ` heading", out)
                # one line a fault: the reader's refusal is not printed beside another
                self.assertNotIn("does not parse as an entry", out)
        tree = self.tree({OLDER: "What was wrong and what changed, with no heading.\n"})
        self.assertEqual(tree.run("--check")[1].splitlines(), [
            f"changelog.d/{OLDER}: does not open with a `### ` heading (line 1 is the entry's heading)"])
        # an entry's notes are part of its file, never a file of their own
        tree = self.tree({OLDER: "### Notes: cross-SDK parity (#4)\n\nNone moves.\n"})
        code, out = tree.run("--check")
        self.assertEqual(code, 1, out)
        self.assertIn("opens with a `### Notes` heading", out)

    def test_a_section_heading_a_marker_and_a_missing_or_doubled_last_newline_are_refused(self):
        cases = {
            ENTRY_OLDER + "\n## [0.3.0] - 2026-03-03\n": f"changelog.d/{OLDER}:7: a `## ` heading",
            ENTRY_OLDER + "\n<!-- line-summary end -->\n": f"changelog.d/{OLDER}:7: a line summary marker",
            ENTRY_OLDER.rstrip("\n"): f"changelog.d/{OLDER}: not ended by exactly one newline",
            ENTRY_OLDER + "\n": f"changelog.d/{OLDER}: not ended by exactly one newline",
            ENTRY_OLDER.replace("\n", "\r\n"): f"changelog.d/{OLDER}: a carriage return",
        }
        for text, refusal in cases.items():
            with self.subTest(refusal):
                tree = self.tree()
                tree.write(OLDER, text.encode("utf-8"))
                code, out = tree.run("--check")
                self.assertEqual(code, 1, out)
                self.assertIn(refusal, out)

    def test_a_second_entry_in_one_fragment_is_refused_with_its_line(self):
        # each entry is a file of its own: a stamp orders one entry
        tree = self.tree({OLDER: ENTRY_OLDER + "\n### Added: another change (#6)\n\nIts text.\n"})
        code, out = tree.run("--check")
        self.assertEqual(code, 1, out)
        self.assertEqual(out.splitlines(), [
            f"changelog.d/{OLDER}:7: a second entry's heading; a fragment is one entry, "
            "each further entry a file of its own"])
        # a bare kind heading with a bullet each is as many entries of the Release page
        tree = self.tree({OLDER: "### Changed\n\n- One thing changed (#6).\n- Another thing changed (#7).\n"})
        self.assertEqual(tree.run("--check"), (1, (
            f"changelog.d/{OLDER}: the notes' reader lists 2 entries in it (a bare kind heading "
            "with a bullet each); a fragment is one entry, each further entry a file of its own\n")))
        tree = self.tree({OLDER: "### Changed\n\n- One thing changed (#6).\n"})
        self.assertEqual(tree.run("--check")[0], 0)
        # an entry's own `### Notes` heading is no second entry, wherever it stands
        tree = self.tree({NEWER: ENTRY_NEWER + "\n### Notes: a second note (#3)\n\nNone moves.\n"})
        self.assertEqual(tree.run("--check")[0], 0)

    def test_a_file_not_named_in_the_form_is_refused(self):
        for name in ["entry.md", "20260102T030405Z-Upper.md", "20260102T030405-no-zone.md",
                     "20260102T030405Z-.md", "20260102T030405Z-a--b.md", "20260102T030405Z-a.txt",
                     "2026-01-02-a.md", "readme.md", "README.txt"]:
            with self.subTest(name):
                tree = self.tree({name: ENTRY_OLDER})
                code, out = tree.run("--check")
                self.assertEqual(code, 1, out)
                self.assertEqual(out.splitlines(), [
                    f"changelog.d/{name}: not a fragment's name; the form is "
                    "`changelog.d/<YYYYMMDDTHHMMSSZ>-<slug>.md`"])
                # and it is no part of the assembled text
                self.assertNotIn("the older change", cf.assembled(tree.root))
        # a folder named in the form is no fragment either
        tree = self.tree()
        (tree.root / cf.FOLDER / OLDER).mkdir(parents=True)
        code, out = tree.run("--check")
        self.assertEqual(code, 1, out)
        self.assertEqual(out.splitlines(), [
            f"changelog.d/{OLDER}: not a fragment's name; the form is "
            "`changelog.d/<YYYYMMDDTHHMMSSZ>-<slug>.md`"])
        self.assertEqual(cf.fragments(tree.root), [])

    def test_the_folders_own_file_is_no_fragment_and_the_fold_leaves_it(self):
        guide = "# The changelog between releases\n\nNo entry.\n"
        tree = self.tree({cf.GUIDE: guide, OLDER: ENTRY_OLDER}, manifest=MANIFEST.replace("0.1.0", "0.2.0"))
        self.assertEqual(cf.strays(tree.root), [])
        self.assertEqual([name for name, _ in cf.fragments(tree.root)], [OLDER])
        self.assertEqual(tree.run("assemble"), (0, "\n" + ENTRY_OLDER + "\n"))
        self.assertEqual(tree.run("fold", "0.2.0", "2026-02-04")[0], 0)
        self.assertEqual(tree.names(), [cf.GUIDE])
        self.assertEqual((tree.root / cf.FOLDER / cf.GUIDE).read_text(encoding="utf-8"), guide)
        self.assertEqual(tree.run("--check")[0], 0)
        # a folder of that name is no file of the folder's own
        tree = self.tree()
        (tree.root / cf.FOLDER / cf.GUIDE).mkdir(parents=True)
        code, out = tree.run("--check")
        self.assertEqual(code, 1, out)
        self.assertEqual(out.splitlines(), [
            f"changelog.d/{cf.GUIDE}: not a fragment's name; the form is "
            "`changelog.d/<YYYYMMDDTHHMMSSZ>-<slug>.md`"])

    def test_a_stamp_that_is_no_date_and_time_of_the_calendar_is_refused(self):
        # fourteen digits in the form that name no time: a mistyped stamp would misorder its entry
        for name in ["99999999T999999Z-a.md", "20261399T256199Z-a.md", "20260230T000000Z-a.md",
                     "20260101T240000Z-a.md", "20260101T006000Z-a.md", "20260101T000060Z-a.md",
                     "00000101T000000Z-a.md"]:
            with self.subTest(name):
                tree = self.tree({name: ENTRY_OLDER})
                code, out = tree.run("--check")
                self.assertEqual(code, 1, out)
                self.assertEqual(out.splitlines(), [
                    f"changelog.d/{name}: the stamp is no date and time of the calendar; the form is "
                    "`changelog.d/<YYYYMMDDTHHMMSSZ>-<slug>.md`, the stamp the UTC time the entry is written"])
                # it is no fragment: not assembled, and a fold is refused with the tree as it was
                self.assertEqual(cf.fragments(tree.root), [])
                self.assertNotIn("the older change", cf.assembled(tree.root))
                self.assertEqual(tree.run("fold", "0.2.0", "2026-02-04")[0], 1)
                self.assertEqual((tree.changelog(), tree.names()), (CHANGELOG, [name]))
        # the last second of a leap day is a time
        tree = self.tree({"20240229T235959Z-a.md": ENTRY_OLDER})
        self.assertEqual(tree.run("--check")[0], 0)
        # and so is the opening second of the year 2000 (the year read whole, four digits)
        tree = self.tree({"20000101T000000Z-a.md": ENTRY_OLDER})
        self.assertEqual(tree.run("--check")[0], 0)

    def test_text_under_unreleased_beside_the_generated_block_is_refused_with_its_line(self):
        by_hand = CHANGELOG.replace("## [Unreleased]\n", "## [Unreleased]\n\n### Fixed: an entry by hand (#5)\n\nText.\n")
        tree = self.tree({OLDER: ENTRY_OLDER}, changelog=by_hand)
        code, out = tree.run("--check")
        self.assertEqual(code, 1, out)
        self.assertEqual(out.splitlines(), [
            "CHANGELOG.md:5: text under `## [Unreleased]` beside the generated block "
            "(`### Fixed: an entry by hand (#5)`); an entry is a file of its own, "
            "`changelog.d/<YYYYMMDDTHHMMSSZ>-<slug>.md`",
            "CHANGELOG.md:7: text under `## [Unreleased]` beside the generated block "
            "(`Text.`); an entry is a file of its own, `changelog.d/<YYYYMMDDTHHMMSSZ>-<slug>.md`",
        ])
        # the generated block alone passes, and an entry beside it is refused
        blocked = CHANGELOG.replace("## [Unreleased]\n", "## [Unreleased]\n\n" + BLOCK)
        tree = self.tree({OLDER: ENTRY_OLDER}, changelog=blocked)
        self.assertEqual(tree.run("--check")[0], 0)
        beside = blocked.replace("<!-- line-summary end -->\n", "<!-- line-summary end -->\n\nBeside it.\n")
        tree = self.tree({OLDER: ENTRY_OLDER}, changelog=beside)
        code, out = tree.run("--check")
        self.assertEqual(code, 1, out)
        self.assertIn("CHANGELOG.md:11: text under `## [Unreleased]` beside the generated block (`Beside it.`)", out)
        # text on the line after the block's end marker, no blank line between, is text beside it
        tight = blocked.replace("<!-- line-summary end -->\n", "<!-- line-summary end -->\nBeside it.\n")
        self.assertEqual(self.tree(changelog=tight).run("--check")[1].splitlines(), [
            "CHANGELOG.md:10: text under `## [Unreleased]` beside the generated block (`Beside it.`); "
            "an entry is a file of its own, `changelog.d/<YYYYMMDDTHHMMSSZ>-<slug>.md`"])
        # and so is text on the line after the section's heading
        tight = CHANGELOG.replace("## [Unreleased]\n", "## [Unreleased]\nBeside it.\n")
        self.assertEqual(self.tree(changelog=tight).run("--check")[1].splitlines(), [
            "CHANGELOG.md:4: text under `## [Unreleased]` beside the generated block (`Beside it.`); "
            "an entry is a file of its own, `changelog.d/<YYYYMMDDTHHMMSSZ>-<slug>.md`"])
        # a line of 80 characters is shown whole, a longer one cut to 77 and three dots
        for length, shown in [(80, "x" * 80), (81, "x" * 77 + "...")]:
            long = CHANGELOG.replace("## [Unreleased]\n", "## [Unreleased]\n\n" + "x" * length + "\n")
            code, out = self.tree(changelog=long).run("--check")
            self.assertEqual(code, 1, out)
            self.assertEqual(out.splitlines(), [
                f"CHANGELOG.md:5: text under `## [Unreleased]` beside the generated block (`{shown}`); "
                "an entry is a file of its own, `changelog.d/<YYYYMMDDTHHMMSSZ>-<slug>.md`"])
        # a block whose end marker is gone is text, and so is a second block
        for broken in [blocked.replace("<!-- line-summary end -->\n", ""),
                       blocked.replace("## [Unreleased]\n", "## [Unreleased]\n\n" + BLOCK)]:
            tree = self.tree(changelog=broken)
            code, out = tree.run("--check")
            self.assertEqual(code, 1, out)
            self.assertIn("beside the generated block (`<!-- line-summary 0.2.0 begin", out)

    def test_a_changelog_whose_leading_heading_is_not_unreleased_is_refused(self):
        for text, refusal in [
            (CHANGELOG.replace("## [Unreleased]\n\n", ""), "CHANGELOG.md has 0 `## [Unreleased]` headings"),
            (CHANGELOG + "\n## [Unreleased]\n", "CHANGELOG.md has 2 `## [Unreleased]` headings"),
            (CHANGELOG.replace("## [Unreleased]\n\n", "## [0.2.0] - 2026-02-02\n\nText.\n\n## [Unreleased]\n\n"),
             "CHANGELOG.md's leading `## [` heading is not `## [Unreleased]` alone on its line"),
            (CHANGELOG.replace("## [Unreleased]\n", "## [Unreleased] - soon\n"),
             "CHANGELOG.md's leading `## [` heading is not `## [Unreleased]` alone on its line"),
        ]:
            with self.subTest(refusal):
                tree = self.tree({OLDER: ENTRY_OLDER}, changelog=text)
                code, out = tree.run("--check")
                self.assertEqual(code, 1, out)
                self.assertIn(refusal, out)

    def test_two_fragments_are_assembled_by_stamp_the_newest_ahead_behind_the_block(self):
        # the older fragment's slug sorts after the newer's and its name before: the stamp decides
        tree = self.tree({OLDER: ENTRY_OLDER, NEWER: ENTRY_NEWER})
        self.assertEqual([name for name, _ in cf.fragments(tree.root)], [NEWER, OLDER])
        code, out = tree.run("assemble")
        self.assertEqual(code, 0)
        self.assertEqual(out, "\n" + ENTRY_NEWER + "\n" + ENTRY_OLDER + "\n")
        # and where the slugs sort the other way the stamp still decides
        swapped = self.tree({"20260102T030405Z-alpha.md": ENTRY_OLDER, "20260203T040506Z-zeta.md": ENTRY_NEWER})
        self.assertEqual([name for name, _ in cf.fragments(swapped.root)],
                         ["20260203T040506Z-zeta.md", "20260102T030405Z-alpha.md"])
        # two of one stamp: by slug
        tree.write("20260203T040506Z-beta.md", ENTRY_OLDER.replace("older", "twin"))
        self.assertEqual([name for name, _ in cf.fragments(tree.root)],
                         [NEWER, "20260203T040506Z-beta.md", OLDER])
        # whatever order the folder lists its files in
        listed = sorted((tree.root / cf.FOLDER).iterdir())
        for order in (listed, listed[::-1]):
            with mock.patch.object(Path, "iterdir", lambda self, order=order: iter(order)):
                self.assertEqual([name for name, _ in cf.fragments(tree.root)],
                                 [NEWER, "20260203T040506Z-beta.md", OLDER])
        # the whole changelog as a reader of [Unreleased] reads it, the file itself untouched
        whole = cf.assembled(tree.root)
        self.assertEqual(tree.changelog(), CHANGELOG)
        self.assertEqual([line for line in fp.section(whole, "Unreleased") if line.startswith("### ")], [
            "### Changed (breaking): the newer change (#3)", "### Notes: cross-SDK parity (#3)",
            "### Fixed: the twin change (#2)", "### Fixed: the older change (#2)"])
        self.assertEqual(fp.section(whole, "0.1.0"), fp.section(CHANGELOG, "0.1.0"))
        # the generated block leads
        tree = self.tree({OLDER: ENTRY_OLDER}, changelog=CHANGELOG.replace("## [Unreleased]\n", "## [Unreleased]\n\n" + BLOCK))
        self.assertEqual(tree.run("assemble")[1], "\n" + BLOCK + "\n" + ENTRY_OLDER + "\n")

    def test_a_fold_writes_the_section_deletes_the_fragments_and_leaves_the_check_clean(self):
        tree = self.tree({OLDER: ENTRY_OLDER, NEWER: ENTRY_NEWER}, manifest=MANIFEST.replace("0.1.0", "0.2.0"))
        # the release's manifest before its fold: the check names the command
        code, out = tree.run("--check")
        self.assertEqual(code, 1, out)
        self.assertEqual(out.splitlines(), [
            "CHANGELOG.md has no `## [0.2.0]` heading while the manifest's version is 0.2.0; "
            "the release pull request runs `changelog_fragments.py fold 0.2.0 <date>`"])
        code, out = tree.run("fold", "0.2.0", "2026-02-04")
        self.assertEqual(code, 0, out)
        self.assertEqual(out, "CHANGELOG.md: `## [0.2.0] - 2026-02-04` written from 2 fragment(s), "
                              "each deleted from `changelog.d/`\n")
        self.assertEqual(tree.names(), [])
        self.assertEqual(tree.changelog(), CHANGELOG.replace(
            "## [Unreleased]\n\n",
            "## [Unreleased]\n\n## [0.2.0] - 2026-02-04\n\n" + ENTRY_NEWER + "\n" + ENTRY_OLDER + "\n"))
        code, out = tree.run("--check")
        self.assertEqual(code, 0, out)
        # the Release page's reader reads the section, and [Unreleased] is empty
        listed, notes, migrations = fp.entries(fp.section(tree.changelog(), "0.2.0"))
        self.assertEqual(listed, ["Changed (breaking): the newer change (#3)", "Fixed: the older change (#2)"])
        self.assertEqual((notes, len(migrations)), (1, 2))
        self.assertEqual([line for line in fp.section(tree.changelog(), "Unreleased") if line.strip()], [])
        self.assertEqual(tree.run("assemble")[1], "\n")
        # the generated block moves under the release's heading with the fragments
        tree = self.tree({OLDER: ENTRY_OLDER}, changelog=CHANGELOG.replace("## [Unreleased]\n", "## [Unreleased]\n\n" + BLOCK))
        self.assertEqual(tree.run("fold", "0.2.0", "2026-02-04")[0], 0)
        self.assertEqual(tree.changelog(), CHANGELOG.replace(
            "## [Unreleased]\n\n", "## [Unreleased]\n\n## [0.2.0] - 2026-02-04\n\n" + BLOCK + "\n" + ENTRY_OLDER + "\n"))
        # the block alone is a section to write, and a prerelease is a version
        tree = self.tree(changelog=CHANGELOG.replace("## [Unreleased]\n", "## [Unreleased]\n\n" + BLOCK))
        self.assertEqual(tree.run("fold", "0.2.0-beta.1", "2026-02-04")[0], 0)
        self.assertEqual(tree.changelog(), CHANGELOG.replace(
            "## [Unreleased]\n\n", "## [Unreleased]\n\n## [0.2.0-beta.1] - 2026-02-04\n\n" + BLOCK + "\n"))
        # two of one stamp are written in the order assembled, by slug
        twins = {"20260203T040506Z-beta.md": ENTRY_OLDER.replace("older", "twin"), NEWER: ENTRY_NEWER}
        tree = self.tree(twins)
        said = tree.run("assemble")[1]
        self.assertEqual(said, "\n" + ENTRY_NEWER + "\n" + twins["20260203T040506Z-beta.md"] + "\n")
        self.assertEqual(tree.run("fold", "0.2.0", "2026-02-04")[0], 0)
        self.assertEqual(tree.changelog(), CHANGELOG.replace(
            "## [Unreleased]\n\n", "## [Unreleased]\n\n## [0.2.0] - 2026-02-04\n" + said))

    def test_a_refused_fold_leaves_the_tree_as_it_was(self):
        for argv, fragments, refusal in [
            (("fold", "0.2", "2026-02-04"), {OLDER: ENTRY_OLDER}, "fold refused: `0.2` is no version"),
            (("fold", "0.2.0", "04/02/2026"), {OLDER: ENTRY_OLDER}, "fold refused: `04/02/2026` is no date"),
            (("fold", "0.1.0", "2026-02-04"), {OLDER: ENTRY_OLDER}, "fold refused: CHANGELOG.md already has a `## [0.1.0]` heading"),
            (("fold", "0.2.0", "2026-02-04"), {}, "fold refused: no fragment under `changelog.d/` and no generated block"),
            (("fold", "0.2.0", "2026-02-04"), {OLDER: ENTRY_OLDER, NEWER: "No heading.\n"},
             f"changelog.d/{NEWER}: does not open with a `### ` heading"),
            (("fold", "0.2.0", "2026-02-04"), {OLDER: ENTRY_OLDER, "entry.md": ENTRY_NEWER},
             "changelog.d/entry.md: not a fragment's name"),
        ]:
            with self.subTest(refusal):
                tree = self.tree(fragments)
                names = tree.names()
                code, out = tree.run(*argv)
                self.assertEqual(code, 1, out)
                self.assertIn(refusal, out)
                self.assertEqual(tree.changelog(), CHANGELOG)
                self.assertEqual(tree.names(), names)

    def test_a_release_cut_without_the_fold_is_refused(self):
        # the heading written by hand, the fragments left: the section is empty
        by_hand = CHANGELOG.replace("## [Unreleased]\n\n", "## [Unreleased]\n\n## [0.2.0] - 2026-02-04\n\n")
        tree = self.tree({OLDER: ENTRY_OLDER}, changelog=by_hand, manifest=MANIFEST.replace("0.1.0", "0.2.0"))
        code, out = tree.run("--check")
        self.assertEqual(code, 1, out)
        self.assertEqual(out.splitlines(), [
            "CHANGELOG.md's `## [0.2.0]` section is empty; the release pull request runs "
            "`changelog_fragments.py fold 0.2.0 <date>`, which writes the fragments under it"])
        # between releases the manifest's version is the last release's, whose section stands
        tree = self.tree({OLDER: ENTRY_OLDER})
        self.assertEqual(tree.run("--check")[0], 0)
        # build metadata is no part of the heading
        tree = self.tree({OLDER: ENTRY_OLDER}, manifest=MANIFEST.replace("0.1.0", "0.1.0+build.5"))
        self.assertEqual(tree.run("--check")[0], 0)

    def test_a_new_fragments_name_is_stamped_now_and_a_bad_slug_is_refused(self):
        tree = self.tree()
        code, out = tree.run("name", "a-change-99")
        self.assertEqual(code, 0, out)
        self.assertRegex(out, r"^changelog\.d/20[0-9]{6}T[0-9]{6}Z-a-change-99\.md\n$")
        self.assertIsNotNone(cf.named(out.strip().split("/", 1)[1]))
        # the stamp is the time in UTC, whatever zone the host keeps
        with mock.patch.object(cf, "datetime", wraps=datetime) as clock:
            clock.now.side_effect = lambda zone=None: datetime(2026, 1, 2, 3, 4, 5, tzinfo=zone)
            self.assertEqual(tree.run("name", "a-change-99"), (0, "changelog.d/20260102T030405Z-a-change-99.md\n"))
            clock.now.assert_called_once_with(timezone.utc)
        # the name printed is judged as `--check` judges a file's (`named`)
        with mock.patch.object(cf, "named", return_value=None):
            self.assertEqual(tree.run("name", "a-change-99")[0], 1)
        for slug in ["A-Change", "a change", "a_change", "-a", ""]:
            self.assertEqual(tree.run("name", slug)[0], 1, slug)
        self.assertEqual(tree.run()[0], 2)
        self.assertEqual(tree.run("fold", "0.2.0")[0], 2)

    def test_the_fragments_of_the_repository_are_entries_and_its_unreleased_holds_the_block_alone(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cf.main(["--check"])
        self.assertEqual(code, 0, out.getvalue())
        whole = cf.assembled()
        held = fp.section(whole, "Unreleased")
        for name, text in cf.fragments():
            lines = text.rstrip("\n").split("\n")
            at = next((i for i in range(len(held)) if held[i:i + len(lines)] == lines), None)
            self.assertIsNotNone(at, f"{name} is not in the assembled [Unreleased]")
        # every other section is the file's own
        file = (cf.ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertEqual(whole.split("\n## [", 2)[2], file.split("\n## [", 2)[2])


# The checkers of the Test Suite's plan step that read the tree's documents, each run on the
# folded copy as the step runs it: a command, or the tests of a script (`unittest`).
FOLDED_CHECKS = (
    ("guides_check.py", "--check"),
    ("links_check.py", "--check"),
    ("rows_from_sources.py", "--check"),
    ("changelog_fragments.py", "--check"),
    ("public_surface.py", "--check"),
    ("unittest", "test_front_pages.py"),
    ("unittest", "test_guides_check.py"),
    ("unittest", "test_links_check.py"),
    ("unittest", "test_changelog_breaks.py"),
    ("unittest", "test_line_summary.py"),
    ("unittest", "test_rows_from_sources.py"),
)


class TheFoldedTree(unittest.TestCase):
    """A release's fold deletes every fragment; the tree it leaves is one every checker of the
    documents passes, the folder the guides name standing with its own file."""

    def test_the_repository_folded_on_a_scratch_copy_passes_every_check_of_its_documents(self):
        scratch = tempfile.TemporaryDirectory(prefix="changelog-folded-")
        self.addCleanup(scratch.cleanup)
        copy = Path(scratch.name) / "tree"
        # the repository's files as the guides check lists them (`walk` of `guides_check.py`)
        for name in guides_check.walk(cf.ROOT):
            source = cf.ROOT / name
            if source.is_symlink() or not source.is_file():
                continue
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, copy / name)
        if not cf.fragments(copy):
            # a tree just folded: one entry of the test's own, so the fold has something to write
            (copy / cf.FOLDER).mkdir(exist_ok=True)
            (copy / cf.FOLDER / OLDER).write_text(ENTRY_OLDER, encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cf.main(["fold", "0.0.1-folded.1", "2000-01-01"], copy)
        self.assertEqual(code, 0, out.getvalue())
        scripts = copy / ".github" / "scripts"
        for script, argument in FOLDED_CHECKS:
            with self.subTest(f"{script} {argument}"):
                if script == "unittest":
                    argv = [sys.executable, "-B", "-m", "unittest", "discover", "-s", str(scripts),
                            "-p", argument]
                else:
                    argv = [sys.executable, "-B", str(scripts / script), argument]
                run = subprocess.run(argv, cwd=copy, capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        # the folder the guides name stands, holding its own file alone
        self.assertEqual(sorted(p.name for p in (copy / cf.FOLDER).iterdir()), [cf.GUIDE])


if __name__ == "__main__":
    unittest.main()

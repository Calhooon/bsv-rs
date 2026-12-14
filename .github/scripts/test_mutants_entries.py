"""The equivalence entries' check against the mutant list (#663)."""

import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(__file__))

import mutants_entries  # noqa: E402


CONFIG = """\
# the head comment
exclude_re = [
  # src/a.rs:10:5, `<` to `<=` (a match).
  '^src/a\\.rs:10:5: replace < with <= in f$',
  # src/b.rs:20:9 and 21:9, `|` to `^` (two of one text).
  '^src/b\\.rs:20:9: replace \\| with \\^ in g$',
  '^src/b\\.rs:21:9: replace \\| with \\^ in g$',
  # src/c.rs:30:7 (a lifetime in the text).
  '''^src/c\\.rs:30:7: replace != with == in W<'a>::h$''',
]
"""

LISTING = {
    "src/a.rs": [
        "src/a.rs:10:5: replace < with <= in f",
        "src/a.rs:10:5: replace < with > in f",
    ],
    "src/b.rs": [
        "src/b.rs:20:9: replace | with ^ in g",
        "src/b.rs:21:9: replace | with ^ in g",
    ],
    "src/c.rs": ["src/c.rs:30:7: replace != with == in W<'a>::h"],
}


def run(config, listing, *flags):
    """The check on a fixture TOML and listing: (exit status, printed text, the TOML after)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "mutants.toml"
        path.write_text(config)
        out = io.StringIO()
        status = mutants_entries.main(["--config", str(path), *flags],
                                      listing_of=lambda f: listing.get(f, []), out=out)
        return status, out.getvalue(), path.read_text()


class Entries(unittest.TestCase):
    def test_every_entry_matching_one_listed_mutant_passes(self):
        status, out, _ = run(CONFIG, LISTING)
        self.assertEqual(status, 0, out)
        self.assertIn("PASS mutants-entries: 4 entries", out)

    def test_a_triple_quoted_entry_with_a_lifetime_is_read_and_matched(self):
        entries = mutants_entries.entries_of(CONFIG)
        self.assertEqual([e.file for e in entries][-1], "src/c.rs")
        status, out, _ = run(CONFIG, {**LISTING, "src/c.rs": []})
        self.assertEqual(status, 1)
        self.assertIn("STALE entry (no listed mutant): ^src/c\\.rs:30:7: replace != with == in W<'a>::h$", out)

    def test_a_miss_names_its_unique_re_point(self):
        listing = {**LISTING, "src/a.rs": ["src/a.rs:12:5: replace < with <= in f",
                                           "src/a.rs:12:5: replace < with > in f"]}
        status, out, after = run(CONFIG, listing)
        self.assertEqual(status, 1)
        self.assertIn("STALE entry (no listed mutant): ^src/a\\.rs:10:5:", out)
        self.assertIn("  re-point to 12:5: src/a.rs:12:5: replace < with <= in f", out)
        self.assertIn("FAIL mutants-entries: 1 of 4 entries", out)
        self.assertEqual(after, CONFIG, "the check alone writes nothing")

    def test_a_miss_with_two_candidates_names_both_and_chooses_none(self):
        listing = {**LISTING, "src/a.rs": ["src/a.rs:12:5: replace < with <= in f",
                                           "src/a.rs:14:5: replace < with <= in f"]}
        status, out, after = run(CONFIG, listing, "--fix")
        self.assertEqual(status, 1)
        self.assertIn("no unique re-point; 2 candidates:", out)
        self.assertIn("  candidate: src/a.rs:12:5: replace < with <= in f", out)
        self.assertIn("  candidate: src/a.rs:14:5: replace < with <= in f", out)
        self.assertNotIn("re-point to", out)
        self.assertEqual(after, CONFIG, "--fix leaves an ambiguous entry alone")

    def test_a_double_match_names_both_lines(self):
        config = CONFIG.replace("'^src/a\\.rs:10:5: replace < with <= in f$'",
                                "'^src/a\\.rs:10:5: replace < with .* in f$'")
        status, out, _ = run(config, LISTING)
        self.assertEqual(status, 1)
        self.assertIn("DOUBLE match (2 mutants): ^src/a\\.rs:10:5: replace < with .* in f$", out)
        self.assertIn("  matches: src/a.rs:10:5: replace < with <= in f", out)
        self.assertIn("  matches: src/a.rs:10:5: replace < with > in f", out)

    def test_a_line_listed_twice_is_one_mutant_for_its_entry(self):
        # A source compiled under two module paths is listed once a path: the same line twice.
        listing = {**LISTING, "src/a.rs": LISTING["src/a.rs"] * 2}
        status, out, _ = run(CONFIG, listing)
        self.assertEqual(status, 0, out)
        self.assertNotIn("DOUBLE match", out)
        # The summary counts it once too: five mutants, as the listing without the twice-listed lines.
        self.assertIn("(3 files, 5 mutants listed)", out)

    def test_a_shift_under_entries_of_one_text_pairs_them_in_line_order(self):
        listing = {**LISTING, "src/b.rs": ["src/b.rs:23:9: replace | with ^ in g",
                                           "src/b.rs:24:9: replace | with ^ in g"]}
        status, out, _ = run(CONFIG, listing)
        self.assertEqual(status, 1)
        self.assertIn("^src/b\\.rs:20:9: replace \\| with \\^ in g$\n  re-point to 23:9:", out)
        self.assertIn("^src/b\\.rs:21:9: replace \\| with \\^ in g$\n  re-point to 24:9:", out)

    def test_a_held_line_is_no_candidate_for_a_stale_entry(self):
        listing = {**LISTING, "src/b.rs": ["src/b.rs:21:9: replace | with ^ in g",
                                           "src/b.rs:22:9: replace | with ^ in g"]}
        status, out, _ = run(CONFIG, listing)
        self.assertEqual(status, 1)
        self.assertIn("^src/b\\.rs:20:9: replace \\| with \\^ in g$\n  re-point to 22:9:", out)

    def test_fix_rewrites_the_entries_and_their_comment_at_once(self):
        listing = {**LISTING,
                   "src/a.rs": ["src/a.rs:11:5: replace < with <= in f"],
                   "src/b.rs": ["src/b.rs:22:9: replace | with ^ in g",
                                "src/b.rs:23:9: replace | with ^ in g"]}
        status, out, after = run(CONFIG, listing, "--fix")
        self.assertEqual(status, 1)
        self.assertIn("rewrote", out)
        want = (CONFIG.replace("src/a.rs:10:5", "src/a.rs:11:5")
                .replace("a\\.rs:10:5", "a\\.rs:11:5")
                .replace("20:9 and 21:9", "22:9 and 23:9")
                .replace("b\\.rs:21:9", "b\\.rs:23:9")
                .replace("b\\.rs:20:9", "b\\.rs:22:9"))
        self.assertEqual(after, want)
        status, out, _ = run(after, listing)
        self.assertEqual(status, 0, out)

    def test_a_one_line_shift_under_adjacent_entries_fails_and_fixes_to_the_listed_set(self):
        # 20 and 21 of one text moved to 21 and 22: the entry at 21 holds the moved 20's
        # mutant, so only the entry at 20 is stale; its re-point is the free 22, and the two
        # entries then exclude the same two mutants, which is all an entry does.
        listing = {**LISTING, "src/b.rs": ["src/b.rs:21:9: replace | with ^ in g",
                                           "src/b.rs:22:9: replace | with ^ in g"]}
        status, out, after = run(CONFIG, listing, "--fix")
        self.assertEqual(status, 1)
        self.assertIn("^src/b\\.rs:20:9: replace \\| with \\^ in g$\n  re-point to 22:9:", out)
        status, out, _ = run(after, listing)
        self.assertEqual(status, 0, out)

    def test_an_entry_of_another_shape_is_refused_as_unreadable(self):
        status, out, _ = run("exclude_re = ['replace < with <=']\n", LISTING)
        self.assertEqual(status, 2)
        self.assertIn("FAIL mutants-entries: not an anchored", out)

    def test_a_repeated_entry_is_named(self):
        config = CONFIG.replace("]\n", "  '^src/a\\.rs:10:5: replace < with <= in f$',\n]\n")
        status, out, _ = run(config, LISTING)
        self.assertEqual(status, 1)
        self.assertIn("DUPLICATE entry: ^src/a\\.rs:10:5:", out)

    def test_a_colored_listing_environment_still_lists_plain_lines(self):
        # ci.yml sets CARGO_TERM_COLOR=always for the whole run, and cargo-mutants 27.1.0 reads
        # it as `--colors` (src/main.rs:443) and styles every `--list` line unless NO_COLOR is set
        # (src/options.rs:257-268, src/list.rs:25-29): PR #679's own `checks` run read all 27
        # entries as STALE. The fake follows that rule; the listing must come out plain.
        def fake_run(args, env=None, **_):
            env = os.environ if env is None else env
            if args[2] == "--version":
                return unittest.mock.Mock(stdout="cargo-mutants 27.1.0\n")
            colors = next((a.split("=", 1)[1] for a in args if a.startswith("--colors=")),
                          env.get("CARGO_TERM_COLOR", "auto"))
            styled = "NO_COLOR" not in env and (colors == "always" or "CLICOLOR_FORCE" in env)
            lines = LISTING.get(args[args.index("--file") + 1], [])
            if styled:
                lines = [f"\x1b[33m{line}\x1b[0m" for line in lines]
            return unittest.mock.Mock(stdout="".join(f"{line}\n" for line in lines))

        env = {"CARGO_TERM_COLOR": "always", "CARGO_MUTANTS_VERSION": "27.1.0"}
        with tempfile.TemporaryDirectory() as tmp, \
                unittest.mock.patch.dict(os.environ, env), \
                unittest.mock.patch.object(mutants_entries.subprocess, "run", fake_run):
            path = Path(tmp) / "mutants.toml"
            path.write_text(CONFIG)
            out = io.StringIO()
            status = mutants_entries.main(["--config", str(path)], out=out)
        self.assertEqual(status, 0, out.getvalue())

    def test_the_repository_entries_are_all_readable(self):
        # The tree's form: the entries in the folder, one file a source, none in the
        # settings file, and nothing the gate's form check refuses.
        root = Path(__file__).resolve().parents[2]
        settings = root / ".cargo/mutants.toml"
        self.assertTrue((root / ".cargo/mutants.d").is_dir())
        self.assertNotIn("exclude_re", mutants_entries.tomllib.loads(settings.read_text()))
        sources, entries, faults = mutants_entries.read_tree(settings)
        self.assertEqual(faults, [])
        self.assertTrue(entries)
        self.assertNotIn(settings, sources)
        for entry in entries:
            self.assertTrue((root / entry.file).is_file(), entry.pattern)
            self.assertEqual(entry.origin.name, mutants_entries.stem_of(entry.file) + ".toml")
        assembled = mutants_entries.tomllib.loads(mutants_entries.assembled_text(settings))
        self.assertEqual(sorted(assembled["exclude_re"]), sorted(e.pattern for e in entries))
        self.assertEqual(len(set(assembled["exclude_re"])), len(entries))


SETTINGS = "# the rule of the list\ntimeout_multiplier = 3.0\n"
A_FILE = """\
# The entries of src/a.rs.
exclude_re = [
  # src/a.rs:10:5, `<` to `<=` (a match).
  '^src/a\\.rs:10:5: replace < with <= in f$',
]
"""
B_FILE = """\
exclude_re = [
  # src/b.rs:20:9 and 21:9, `|` to `^` (two of one text).
  '^src/b\\.rs:20:9: replace \\| with \\^ in g$',
  '^src/b\\.rs:21:9: replace \\| with \\^ in g$',
]
"""
C_FILE = """\
exclude_re = [
  # src/sub/c.rs:30:7 (a lifetime in the text).
  '''^src/sub/c\\.rs:30:7: replace != with == in W<'a>::h$''',
]
"""
FOLDER = {"a.toml": A_FILE, "b.toml": B_FILE, "sub-c.toml": C_FILE}
FOLDER_LISTING = {**LISTING, "src/sub/c.rs": ["src/sub/c.rs:30:7: replace != with == in W<'a>::h"]}


def run_folder(files, listing=None, *flags, settings=SETTINGS):
    """The check on a fixture tree in the folder's form: (exit status, printed text, the
    folder's files after, the settings file after)."""
    listing = FOLDER_LISTING if listing is None else listing
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "mutants.toml"
        path.write_text(settings)
        folder = Path(tmp) / "mutants.d"
        folder.mkdir()
        for name, text in files.items():
            (folder / name).write_text(text)
        out = io.StringIO()
        status = mutants_entries.main(["--config", str(path), *flags],
                                      listing_of=lambda f: listing.get(f, []), out=out)
        after = {p.name: p.read_text() for p in sorted(folder.iterdir())}
        return status, out.getvalue(), after, path.read_text()


class OneFileASource(unittest.TestCase):
    """The entries one file a measured source (`.cargo/mutants.d/<source-stem>.toml`), so
    two changes to two sources never edit one file; the gate reads the folder and the
    tool is given the assembled configuration."""

    def test_a_source_names_its_file(self):
        self.assertEqual(mutants_entries.stem_of("src/script/spend/push.rs"), "script-spend-push")
        self.assertEqual(mutants_entries.stem_of("src/transaction/beef.rs"), "transaction-beef")
        self.assertEqual(mutants_entries.stem_of("src/transaction/beef/collect.rs"),
                         "transaction-beef-collect")
        self.assertIsNone(mutants_entries.stem_of("tests/a.rs"))
        self.assertIsNone(mutants_entries.stem_of("src/a.txt"))
        self.assertEqual(mutants_entries.entries_dir(Path(".cargo/mutants.toml")),
                         Path(".cargo/mutants.d"))

    def test_the_folders_entries_are_checked_as_one_list(self):
        status, out, after, _ = run_folder(FOLDER)
        self.assertEqual(status, 0, out)
        self.assertIn("PASS mutants-entries: 4 entries, each one listed mutant (3 files", out)
        self.assertEqual(after, FOLDER, "the check alone writes nothing")

    def test_a_stale_entry_of_the_folder_is_refused_and_fixed_in_its_own_file(self):
        listing = {**FOLDER_LISTING, "src/b.rs": ["src/b.rs:22:9: replace | with ^ in g",
                                                  "src/b.rs:23:9: replace | with ^ in g"]}
        status, out, after, _ = run_folder(FOLDER, listing)
        self.assertEqual(status, 1)
        self.assertIn("STALE entry (no listed mutant): ^src/b\\.rs:20:9:", out)
        self.assertIn("FAIL mutants-entries: 2 of 4 entries", out)
        self.assertEqual(after, FOLDER)
        status, out, after, settings = run_folder(FOLDER, listing, "--fix")
        self.assertEqual(status, 1)
        self.assertEqual(out.count("rewrote"), 1)
        self.assertIn("b.toml; run again to check it", out)
        want = (B_FILE.replace("20:9 and 21:9", "22:9 and 23:9")
                .replace("b\\.rs:21:9", "b\\.rs:23:9").replace("b\\.rs:20:9", "b\\.rs:22:9"))
        self.assertEqual(after, {**FOLDER, "b.toml": want})
        self.assertEqual(settings, SETTINGS)
        status, out, _, _ = run_folder(after, listing)
        self.assertEqual(status, 0, out)

    def test_an_entry_in_another_sources_file_is_refused(self):
        # Every entry names one listed mutant, and one of them sits in src/a.rs's file.
        moved = {"a.toml": A_FILE.replace("]\n", "  '^src/b\\.rs:20:9: replace \\| with \\^ in g$',\n]\n"),
                 "b.toml": B_FILE.replace("  '^src/b\\.rs:20:9: replace \\| with \\^ in g$',\n", ""),
                 "sub-c.toml": C_FILE}
        status, out, after, _ = run_folder(moved)
        self.assertEqual(status, 1, out)
        self.assertIn("WRONG FILE entry in ", out)
        self.assertIn("a.toml: ^src/b\\.rs:20:9: replace \\| with \\^ in g$\n  belongs in ", out)
        self.assertIn("mutants.d/b.toml", out)
        self.assertIn("FAIL mutants-entries: 1 faults of form", out)
        self.assertNotIn("STALE", out)
        self.assertEqual(after, moved)
        # A file named for a directory's other source is the wrong file too.
        status, out, _, _ = run_folder({"a.toml": A_FILE, "b.toml": B_FILE, "c.toml": C_FILE})
        self.assertEqual(status, 1, out)
        self.assertIn("mutants.d/sub-c.toml", out)

    def test_a_file_holding_no_entry_is_refused(self):
        for empty in ("", "# src/a.rs has no entry left\n", "exclude_re = []\n",
                      "exclude_re = [\n  # the rule of an entry that left\n]\n"):
            status, out, _, _ = run_folder({**FOLDER, "d.toml": empty})
            self.assertEqual(status, 1, empty)
            self.assertIn("EMPTY file: ", out)
            self.assertIn("d.toml holds no entry (remove it with its last entry)", out)
            self.assertIn("FAIL mutants-entries: 1 faults of form", out)

    def test_an_entry_in_the_settings_file_beside_the_folder_is_refused(self):
        settings = SETTINGS + "exclude_re = [\n  '^src/a\\.rs:10:5: replace < with > in f$',\n]\n"
        status, out, _, _ = run_folder(FOLDER, settings=settings)
        self.assertEqual(status, 1, out)
        self.assertIn("ENTRIES in ", out)
        self.assertIn("mutants.toml: an entry lives in ", out)

    def test_a_setting_or_a_stray_path_in_the_folder_is_refused(self):
        status, out, _, _ = run_folder({**FOLDER, "a.toml": "timeout_multiplier = 2.0\n" + A_FILE})
        self.assertEqual(status, 1, out)
        self.assertIn("SETTING in ", out)
        self.assertIn("a.toml: timeout_multiplier (a setting lives in ", out)
        for stray in ("notes.md", "Upper.toml", "a.b.toml", "a.toml.orig"):
            status, out, _, _ = run_folder({**FOLDER, stray: A_FILE})
            self.assertEqual(status, 1, stray)
            self.assertIn(f"{stray} is no <source-stem>.toml", out)

    def test_a_folder_file_that_is_no_toml_fails_as_unread(self):
        status, out, _, _ = run_folder({**FOLDER, "a.toml": "exclude_re = [\n"})
        self.assertEqual(status, 2, out)
        self.assertIn("FAIL mutants-entries:", out)

    def test_the_assembled_configuration_is_the_settings_and_every_entry(self):
        text = mutants_entries.assembled(SETTINGS, FOLDER)
        self.assertTrue(text.startswith(SETTINGS))
        read = mutants_entries.tomllib.loads(text)
        self.assertEqual(read["timeout_multiplier"], 3.0)
        self.assertEqual(read["exclude_re"], [
            "^src/a\\.rs:10:5: replace < with <= in f$",
            "^src/b\\.rs:20:9: replace \\| with \\^ in g$",
            "^src/b\\.rs:21:9: replace \\| with \\^ in g$",
            "^src/sub/c\\.rs:30:7: replace != with == in W<'a>::h$"])
        # No settings file, or one of comments alone: the entries alone.
        for settings in (None, "", "# the rule\n"):
            read = mutants_entries.tomllib.loads(mutants_entries.assembled(settings, FOLDER))
            self.assertEqual((sorted(read), len(read["exclude_re"])), (["exclude_re"], 4))
        # An empty folder is a configuration of no entry, never the settings' own.
        self.assertEqual(mutants_entries.tomllib.loads(
            mutants_entries.assembled(SETTINGS, {}))["exclude_re"], [])

    def test_an_entry_of_any_text_assembles_to_itself(self):
        for pattern in ("^src/a\\.rs:1:1: replace 'a' with \"b\" in f$",
                        "^src/a\\.rs:1:1: it's '''quoted''' in f$",
                        "^src/a\\.rs:1:1: ends with a quote '",
                        "^src/a\\.rs:1:1: a back\\\\slash and \"both\" 'kinds'''' in f$"):
            held = "exclude_re = [" + json.dumps(pattern) + "]\n"
            self.assertEqual(mutants_entries.tomllib.loads(held)["exclude_re"], [pattern])
            read = mutants_entries.tomllib.loads(mutants_entries.assembled("", {"a.toml": held}))
            self.assertEqual(read["exclude_re"], [pattern])

    def test_a_tree_older_than_the_folder_assembles_to_its_own_file(self):
        self.assertEqual(mutants_entries.assembled(CONFIG, None), CONFIG)
        self.assertEqual(mutants_entries.assembled(None, None), "")

    def test_what_cannot_be_assembled_faithfully_is_refused(self):
        with self.assertRaises(ValueError) as fault:
            mutants_entries.assembled(CONFIG, FOLDER)
        self.assertIn("holds `exclude_re` beside", str(fault.exception))
        with self.assertRaises(ValueError) as fault:
            mutants_entries.assembled(SETTINGS, {"a.toml": "jobs = 2\n" + A_FILE})
        self.assertIn("a key other than `exclude_re`: jobs", str(fault.exception))
        # A settings file ending in a table would take the array as that table's key.
        with self.assertRaises(ValueError) as fault:
            mutants_entries.assembled("[profile]\nx = 1\n", FOLDER)
        self.assertIn("does not read back as the folder's entries", str(fault.exception))

    def test_assemble_writes_the_file_the_tool_is_given_and_prints_its_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mutants.toml"
            path.write_text(SETTINGS)
            (Path(tmp) / "mutants.d").mkdir()
            for name, text in FOLDER.items():
                (Path(tmp) / "mutants.d" / name).write_text(text)
            want = mutants_entries.assembled(SETTINGS, FOLDER)

            def refuse(_):
                raise AssertionError("assembling lists nothing")

            out = io.StringIO()
            dest = Path(tmp) / "scratch" / "assembled.toml"
            status = mutants_entries.main(["--config", str(path), "--assemble", str(dest)],
                                          listing_of=refuse, out=out)
            self.assertEqual((status, out.getvalue()), (0, f"{dest.resolve()}\n"))
            self.assertEqual(dest.read_text(), want)
            # No file named: a scratch file, the same one for the same text.
            out = io.StringIO()
            with unittest.mock.patch.object(mutants_entries.tempfile, "gettempdir",
                                            return_value=tmp):
                status = mutants_entries.main(["--config", str(path), "--assemble"],
                                              listing_of=refuse, out=out)
                again = mutants_entries.write_assembled(path)
            scratch = Path(out.getvalue().strip())
            self.assertEqual((status, scratch, scratch.read_text()), (0, again, want))
            self.assertTrue(scratch.is_absolute())
            self.assertEqual(scratch.parent, Path(tmp).resolve())
            self.assertEqual(path.read_text(), SETTINGS)

    def test_two_configurations_are_two_scratch_files_and_a_failed_assembly_is_status_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mutants.toml"
            path.write_text(SETTINGS)
            (Path(tmp) / "mutants.d").mkdir()
            (Path(tmp) / "mutants.d" / "a.toml").write_text(A_FILE)
            with unittest.mock.patch.object(mutants_entries.tempfile, "gettempdir",
                                            return_value=tmp):
                one = mutants_entries.write_assembled(path)
                (Path(tmp) / "mutants.d" / "b.toml").write_text(B_FILE)
                two = mutants_entries.write_assembled(path)
            # The scratch file is named by its text: another tree's is another file.
            self.assertNotEqual(one, two)
            self.assertNotEqual(one.read_text(), two.read_text())
            # An entry beside the folder is not assembled: status 2 and no path printed.
            path.write_text(CONFIG)
            out = io.StringIO()
            status = mutants_entries.main(["--config", str(path), "--assemble"], out=out)
            self.assertEqual(status, 2)
            self.assertTrue(out.getvalue().startswith("FAIL mutants-entries: "), out.getvalue())


if __name__ == "__main__":
    unittest.main()

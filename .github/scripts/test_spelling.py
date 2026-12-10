"""The spelling check (`typos` under `_typos.toml`, #1341) on the tree and on planted faults.

The Test Suite's plan step installs typos at the version `.github/typos-requirements.txt`
pins and runs these tests with `TYPOS` naming its binary. Without `TYPOS`, a `typos` on the
`PATH` is used; with neither, the tests are skipped, so a run of every script's tests on a
host without the tool passes over them and the plan step is where they judge.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "_typos.toml"


def typos_binary():
    named = os.environ.get("TYPOS")
    if named:
        return named
    return shutil.which("typos")


BINARY = typos_binary()

# The planted misspellings, written in two parts so this file reads as spelt.
PRECEDING = "prece" + "eding"
ENTRIES = "entr" + "ys"
UNPARSABLE = "unpars" + "eable"


@unittest.skipIf(BINARY is None, "no typos binary: set TYPOS or put typos on the PATH")
class SpellingTest(unittest.TestCase):
    def run_typos(self, *args, cwd=ROOT):
        return subprocess.run(
            [BINARY, "--format", "brief", *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
        )

    def planted(self, relative, text):
        """Writes `text` at `relative` in a fresh folder holding the repository's configuration,
        and runs the check there as it runs at the root."""
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        shutil.copy(CONFIG, folder / "_typos.toml")
        path = folder / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return self.run_typos(cwd=folder)

    def test_the_tree_passes(self):
        result = self.run_typos()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_misspelling_in_a_document_is_refused(self):
        result = self.planted("docs/planted.md", f"The {PRECEDING} entry is read.\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("docs/planted.md:1:", result.stdout)
        self.assertIn(f"`{PRECEDING}`", result.stdout)

    def test_a_misspelling_beside_a_digit_is_refused(self):
        result = self.planted("docs/planted.md", f"The {PRECEDING}2 entry is read.\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("docs/planted.md:1:", result.stdout)

    def test_a_misspelling_in_a_test_name_is_refused(self):
        result = self.planted(
            "tests/planted.rs", f"#[test]\nfn a_matching_{ENTRIES}_bump_is_kept() {{}}\n"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tests/planted.rs:2:", result.stdout)
        self.assertIn(f"`{ENTRIES}`", result.stdout)

    def test_a_misspelling_in_a_script_under_github_is_refused(self):
        result = self.planted(".github/scripts/planted.py", f"# the {UNPARSABLE} text\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(".github/scripts/planted.py:1:", result.stdout)

    def test_a_misspelling_under_src_is_refused(self):
        """The crate's sources are read: a comment and a unit test's name in a module, a
        guide, and a module beside the word lists, which are left out by their extension."""
        planted = (
            ("src/planted.rs", f"// the {PRECEDING} entry\n", 1),
            (
                "src/planted_tests.rs",
                f"#[test]\nfn a_matching_{ENTRIES}_bump_is_kept() {{}}\n",
                2,
            ),
            ("src/CLAUDE.md", f"The {UNPARSABLE} text.\n", 1),
            ("src/compat/bip39/wordlists/mod.rs", f"// the {PRECEDING} entry\n", 1),
        )
        for relative, text, line in planted:
            with self.subTest(relative=relative):
                result = self.planted(relative, text)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"{relative}:{line}:", result.stdout)

    def test_a_new_name_beside_a_listed_old_name_is_refused(self):
        """A renamed test's old name is listed as written; a new name of its shape is read."""
        for name in (
            f"a_new_test_kept_in_its_child{'s'}_closure_900",
            f"the_bytes_held_are_the_{ENTRIES}_fields_counted_900",
            f"a_held_{ENTRIES}_output_values_900",
        ):
            with self.subTest(name=name):
                result = self.planted("src/planted_tests.rs", f"#[test]\nfn {name}() {{}}\n")
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("src/planted_tests.rs:2:", result.stdout)

    def test_a_commit_id_a_key_and_the_listed_words_pass(self):
        result = self.planted(
            "docs/planted.md",
            "On `edf6e03` and `b61afe78`, the share `2.HmRE69k7X36GA5WAPZxPgSgaAhf4v2PJFnaA9uHwuyP4`,"
            " the opcode 0xba, the DAA height and Toom-3.\n",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_excluded_paths_are_not_read(self):
        for relative in (
            "src/compat/bip39/wordlists/planted.txt",
            "src/wallet/collation_latin1.txt",
            "tests/vectors/planted.txt",
            "CHANGELOG.md",
        ):
            with self.subTest(relative=relative):
                result = self.planted(relative, f"// the {PRECEDING} entry\n")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

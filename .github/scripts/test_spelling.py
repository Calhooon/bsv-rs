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

    def test_a_commit_id_a_key_and_the_listed_words_pass(self):
        result = self.planted(
            "docs/planted.md",
            "On `edf6e03` and `b61afe78`, the share `2.HmRE69k7X36GA5WAPZxPgSgaAhf4v2PJFnaA9uHwuyP4`,"
            " the opcode 0xba, the DAA height and Toom-3.\n",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_excluded_paths_are_not_read(self):
        for relative in ("src/planted.rs", "tests/vectors/planted.txt", "CHANGELOG.md"):
            with self.subTest(relative=relative):
                result = self.planted(relative, f"// the {PRECEDING} entry\n")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()

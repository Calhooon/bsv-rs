"""The TOML check (taplo under `taplo.toml`, #1341) on the tree and on planted faults.

The Test Suite's plan step installs taplo at the version `.github/taplo-requirements.txt`
pins and runs these tests with `TAPLO` naming its binary. Without `TAPLO`, a `taplo` on the
`PATH` is used; with neither, the tests are skipped, so a run of every script's tests on a
host without the tool passes over them and the plan step is where they judge.
"""

import os
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / "taplo.toml"


def taplo_binary():
    named = os.environ.get("TAPLO")
    if named:
        return named
    return shutil.which("taplo")


BINARY = taplo_binary()


def tracked_toml():
    listed = subprocess.run(
        ["git", "ls-files", "*.toml"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout
    return [line for line in listed.splitlines() if line]


@unittest.skipIf(BINARY is None, "no taplo binary: set TAPLO or put taplo on the PATH")
class TomlTest(unittest.TestCase):
    def run_taplo(self, command, files, cwd=ROOT):
        return subprocess.run(
            [BINARY, *command, *files],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
        )

    def lint(self, files, cwd=ROOT):
        return self.run_taplo(["lint", "--no-schema"], files, cwd)

    def fmt_check(self, files, cwd=ROOT):
        return self.run_taplo(["fmt", "--check"], files, cwd)

    def planted(self, relative, text):
        """Writes `text` at `relative` in a fresh folder holding the repository's configuration,
        and returns the folder, where the check runs as it runs at the root."""
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        shutil.copy(CONFIG, folder / "taplo.toml")
        path = folder / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return folder

    def test_the_tree_parses_and_keeps_its_layout(self):
        files = tracked_toml()
        self.assertIn("Cargo.toml", files)
        result = self.lint(files)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        result = self.fmt_check(files)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_syntax_fault_is_refused(self):
        folder = self.planted("planted.toml", "[package]\nname = \"a\"\nfeatures = [\"b\",\n")
        self.assertNotEqual(self.lint(["planted.toml"], folder).returncode, 0)
        self.assertNotEqual(self.fmt_check(["planted.toml"], folder).returncode, 0)

    def test_a_key_written_twice_is_refused(self):
        folder = self.planted("planted.toml", "[features]\nfull = []\nfull = [\"a\"]\n")
        result = self.lint(["planted.toml"], folder)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_table_written_twice_is_refused(self):
        folder = self.planted("planted.toml", "[lints]\na = 1\n\n[lints]\nb = 2\n")
        self.assertNotEqual(self.lint(["planted.toml"], folder).returncode, 0)

    def test_a_row_out_of_the_layout_is_refused(self):
        folder = self.planted("planted.toml", "[package]\nname  =  \"a\"\n")
        self.assertEqual(self.lint(["planted.toml"], folder).returncode, 0)
        result = self.fmt_check(["planted.toml"], folder)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_row_and_its_comments_are_kept_as_written(self):
        text = (
            "[features]\n"
            "# the dependency order, not the alphabet\n"
            "script = [\"primitives\"]\n"
            "block = [\"primitives\"] # beside its row\n"
            "full = [\"script\", \"block\", \"transaction\", \"wallet\", \"messages\", \"compat\", "
            "\"totp\", \"auth\", \"overlay\"]\n"
            "wrapped = [\n"
            "  \"b\",\n"
            "  \"a\",\n"
            "  # the next row's reason\n"
            "  \"c\",\n"
            "]\n"
        )
        folder = self.planted("planted.toml", text)
        result = self.fmt_check(["planted.toml"], folder)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_padded_column_of_entries_is_refused(self):
        folder = self.planted("planted.toml", "[package]\nname    = \"a\"\nversion = \"1\"\n")
        self.assertEqual(self.lint(["planted.toml"], folder).returncode, 0)
        result = self.fmt_check(["planted.toml"], folder)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        folder = self.planted("planted.toml", "[package]\nname = \"a\"\nversion = \"1\"\n")
        result = self.fmt_check(["planted.toml"], folder)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_trailing_comments_are_not_padded_into_a_column(self):
        text = (
            "[features]\n"
            "block = [\"primitives\"] # beside its row\n"
            "transaction = [\"script\", \"block\"] # beside the next row\n"
        )
        folder = self.planted("planted.toml", text)
        result = self.fmt_check(["planted.toml"], folder)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        padded = (
            "[features]\n"
            "block = [\"primitives\"]             # beside its row\n"
            "transaction = [\"script\", \"block\"] # beside the next row\n"
        )
        folder = self.planted("planted.toml", padded)
        result = self.fmt_check(["planted.toml"], folder)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_fixtures_are_left_as_written(self):
        folder = self.planted(
            ".github/scripts/fixtures/planted/Cargo.toml", "[package]\nname  =  \"a\"\n"
        )
        result = self.fmt_check([".github/scripts/fixtures/planted/Cargo.toml"], folder)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_four_space_files_keep_their_indent(self):
        for name in ("clippy.toml", "deny.toml"):
            with self.subTest(name=name):
                folder = self.planted(name, "a = [\n  \"x\",\n]\n")
                self.assertNotEqual(self.fmt_check([name], folder).returncode, 0)
                folder = self.planted(name, "a = [\n    \"x\",\n]\n")
                result = self.fmt_check([name], folder)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_the_configuration_is_itself_checked_and_names_its_choices(self):
        self.assertIn("taplo.toml", tracked_toml())
        formatting = tomllib.loads(CONFIG.read_text(encoding="utf-8"))["formatting"]
        for key in (
            "reorder_keys",
            "reorder_arrays",
            "array_auto_expand",
            "array_auto_collapse",
            "align_entries",
            "align_comments",
        ):
            with self.subTest(key=key):
                self.assertIs(formatting[key], False)


if __name__ == "__main__":
    unittest.main()

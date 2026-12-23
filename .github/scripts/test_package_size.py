"""The package size gate (#1458): the ceiling below the registry's limit, the gate red over it
and green under it, judged on a stand-in file; the docs folder, save its migration pages, out of
the manifest's package; and the gate's package the commit's, an untracked file of a small
repository of the test's own left out of it, its name and version the commit's manifest's and
its lockfile the workspace's.
The crate is never built."""

import io
import os
import shutil
import subprocess
import tarfile
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest import mock
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(__file__))

import package_size  # noqa: E402


def stand_in(directory: str, size: int) -> Path:
    path = Path(directory) / "bsv-rs-0.0.0.crate"
    path.write_bytes(b"\0" * size)
    return path


class Ceiling(unittest.TestCase):
    def test_the_ceiling_stands_below_the_registry_limit(self):
        self.assertEqual(package_size.REGISTRY_LIMIT, 10_485_760)
        self.assertEqual(package_size.CEILING, 9_961_472)
        self.assertLess(package_size.CEILING, package_size.REGISTRY_LIMIT)

    def test_the_docs_folder_is_left_out_of_the_package_save_the_migration_pages(self):
        manifest = tomllib.loads((package_size.ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        exclude = manifest["package"]["exclude"]
        self.assertIn("/docs/", exclude)
        # the last pattern that matches a file decides, so the pages' own stands after the folder's
        self.assertIn("!/docs/MIGRATION-*.md", exclude[exclude.index("/docs/"):])


class Gate(unittest.TestCase):
    def run_check(self, path: Path) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = package_size.main(["check", "--crate", str(path)])
        return code, out.getvalue()

    def test_a_package_over_the_ceiling_is_red(self):
        with tempfile.TemporaryDirectory() as directory:
            code, out = self.run_check(stand_in(directory, package_size.CEILING + 1))
        self.assertEqual(code, 1)
        self.assertIn("over the ceiling", out)
        self.assertIn("by 1 bytes", out)

    def test_a_package_past_the_registry_limit_is_red(self):
        with tempfile.TemporaryDirectory() as directory:
            code, _ = self.run_check(stand_in(directory, package_size.REGISTRY_LIMIT + 1))
        self.assertEqual(code, 1)

    def test_a_package_at_the_ceiling_is_green(self):
        with tempfile.TemporaryDirectory() as directory:
            code, out = self.run_check(stand_in(directory, package_size.CEILING))
        self.assertEqual(code, 0)
        self.assertIn("(0 bytes under it)", out)

    def test_a_package_under_the_ceiling_is_green(self):
        with tempfile.TemporaryDirectory() as directory:
            code, out = self.run_check(stand_in(directory, 1024))
        self.assertEqual(code, 0)
        self.assertIn(f"{package_size.CEILING - 1024} bytes under it", out)

    def test_a_package_that_is_not_there_is_red(self):
        with tempfile.TemporaryDirectory() as directory:
            code, _ = self.run_check(Path(directory) / "absent.crate")
        self.assertEqual(code, 1)


MANIFEST = ('[package]\nname = "size-probe"\nversion = "{version}"\nedition = "2021"\n'
            'description = "a probe"\nlicense = "MIT"\n')


def git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                    "-c", "commit.gpgsign=false", *args],
                   cwd=root, check=True, capture_output=True)


@unittest.skipUnless(shutil.which("cargo") and shutil.which("git"), "needs cargo and git")
class TheCommitIsMeasured(unittest.TestCase):
    """The gate packages the commit: a file the workspace holds and the commit does not (CI's
    checkouts of other repositories beside the crate) is no part of what it measures."""

    @staticmethod
    def probe(directory: str) -> Path:
        """A small crate committed at version 0.1.0, its lockfile left out of the commit as the
        crate's is."""
        root = Path(directory) / "repo"
        (root / "src").mkdir(parents=True)
        (root / "Cargo.toml").write_text(MANIFEST.format(version="0.1.0"), encoding="utf-8")
        (root / "src" / "lib.rs").write_text("pub fn probe() {}\n", encoding="utf-8")
        (root / ".gitignore").write_text("/target/\nCargo.lock\n", encoding="utf-8")
        git(root, "init", "--quiet")
        git(root, "add", "-A")
        git(root, "commit", "--quiet", "-m", "probe")
        return root

    @staticmethod
    def build(root: Path) -> Path:
        environment = {k: v for k, v in os.environ.items() if k != "CARGO_TARGET_DIR"}
        with mock.patch.dict(os.environ, environment, clear=True):
            return package_size.built_package(root)

    def test_the_workspace_lockfile_is_the_packaged_one(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.probe(directory)
            (root / "Cargo.lock").write_text(
                "# the workspace lockfile\nversion = 4\n\n[[package]]\nname = \"size-probe\"\n"
                "version = \"0.1.0\"\n", encoding="utf-8")
            crate = self.build(root)
            with tarfile.open(crate, "r:gz") as archive:
                member = archive.extractfile("size-probe-0.1.0/Cargo.lock")
                assert member is not None
                lock = member.read().decode("utf-8")
        self.assertIn("# the workspace lockfile", lock)

    def test_the_name_and_version_are_the_commits_manifests(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.probe(directory)
            (root / "Cargo.toml").write_text(MANIFEST.format(version="0.2.0"), encoding="utf-8")
            crate = self.build(root)
            self.assertEqual(crate.name, "size-probe-0.1.0.crate")
            self.assertTrue(crate.is_file(), crate)

    def test_an_untracked_file_in_the_workspace_is_no_part_of_the_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.probe(directory)
            (root / "corpus").mkdir()
            (root / "corpus" / "large.bin").write_bytes(os.urandom(256 * 1024))
            crate = self.build(root)
            with tarfile.open(crate, "r:gz") as archive:
                names = archive.getnames()
            worktrees = subprocess.run(["git", "worktree", "list", "--porcelain"], cwd=root,
                                       check=True, capture_output=True, text=True).stdout
        self.assertIn("size-probe-0.1.0/src/lib.rs", names)
        self.assertFalse([name for name in names if "corpus" in name], names)
        self.assertEqual(worktrees.count("worktree "), 1, worktrees)


if __name__ == "__main__":
    unittest.main()

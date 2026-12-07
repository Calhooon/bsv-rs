"""The layout scripts' own tests (#1346): run by `tools/bench-compare/tests/layouts.rs`.

    python3 -B -m unittest discover -s tools/layouts -p 'test_layouts.py'

Nothing is built and no benchmark runs: `measure.py`'s commands are answered by a stand-in.
"""

from __future__ import annotations

import ast
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import measure
import mkorder
import rustc_order

HERE = Path(__file__).resolve().parent
SCRIPTS = ("measure.py", "mkorder.py", "rustc_order.py", "test_layouts.py")


class RunsOnTheHostsPython(unittest.TestCase):
    """Every script runs on Python 3.9, the `python3` a macOS host ships."""

    def test_every_script_parses_as_python_3_9_1346(self) -> None:
        for name in SCRIPTS:
            source = (HERE / name).read_text(encoding="utf-8")
            ast.parse(source, filename=name, feature_version=(3, 9))
            # An annotation such as `str | None` is evaluated at import before Python 3.10
            # unless the annotations are postponed.
            self.assertIn("from __future__ import annotations\n", source, name)

    def test_an_older_python_is_refused_in_words_1346(self) -> None:
        for module, words in (
            (measure, "measure.py: needs Python 3.9 or later"),
            (mkorder, "mkorder.py: needs Python 3.9 or later"),
            (rustc_order, "rustc_order.py: needs Python 3.9 or later"),
        ):
            with mock.patch.object(sys, "version_info", (3, 8, 18, "final", 0)):
                with self.assertRaises(SystemExit) as raised:
                    module.require_python()
            self.assertEqual(str(raised.exception), words)
            module.require_python()

    def test_each_script_imports_under_a_python_3_9_of_the_host_1346(self) -> None:
        python = shutil.which("python3.9")
        if python is None and Path("/usr/bin/python3").is_file():
            version = subprocess.run(
                ["/usr/bin/python3", "-c", "import sys; print(sys.version_info[:2])"],
                capture_output=True,
                text=True,
                check=False,
            ).stdout.strip()
            python = "/usr/bin/python3" if version == "(3, 9)" else None
        if python is None:
            self.skipTest("no Python 3.9 on this host")
        for name in ("measure", "mkorder", "rustc_order"):
            done = subprocess.run(
                [python, "-I", "-B", "-c", f"import sys; sys.path.insert(0, {str(HERE)!r}); import {name}"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(done.returncode, 0, f"{name}: {done.stderr}")


class Arguments(unittest.TestCase):
    """A bad argument is refused in `measure.py`'s words, never a traceback."""

    def refused(self, argv: list[str]) -> str:
        with mock.patch.object(sys, "platform", "darwin"):
            with self.assertRaises(SystemExit) as raised:
                measure.main(argv)
        return str(raised.exception)

    def test_a_bad_argument_is_refused_in_words_1346(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            out = str(Path(scratch) / "out")
            for argv, words in (
                (["--layouts", "three", "--output", out], "--layouts takes a count, not 'three'"),
                (["--output", out, "--layouts"], "--layouts needs a count"),
                (["--layouts", "3", "--output"], "--output needs a folder"),
                (["--layouts", "3", "--output", out, "--repo"], "--repo needs a folder"),
                (["--layouts", "1", "--output", out], "--layouts counts from 2"),
            ):
                text = self.refused(argv)
                self.assertTrue(text.startswith("measure.py: "), text)
                self.assertIn(words, text)


class LeavesTheTreeAsBuilt(unittest.TestCase):
    """After a layout run, ended or failed, the next cargo build in the target folder compiles
    the bench crates again: their sources are newer than every binary the run left."""

    def setUp(self) -> None:
        self.scratch = Path(tempfile.mkdtemp(prefix="layouts-test-"))
        self.tree = self.scratch / "tree"
        (self.tree / "benches").mkdir(parents=True)
        self.sources = [self.tree / "benches" / f"{name}.rs" for name in ("alpha", "beta")]
        for source in self.sources:
            source.write_text("fn main() {}\n", encoding="utf-8")
            os.utime(source, (1_000_000, 1_000_000))
        self.target = self.scratch / "target"
        (self.target / "release" / "deps").mkdir(parents=True)
        self.out = self.scratch / "out"
        self.last_build = 0.0

    def tearDown(self) -> None:
        shutil.rmtree(self.scratch)

    def stand_in(self, fail_at: int | None) -> Any:
        """Answers `measure.py`'s commands: a measure of layout k writes each bench binary with
        k's bytes; the measure of layout `fail_at` then fails, as a bench that fails after its
        build does."""

        def run(command: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
            if "--measure" in command:
                k = int(command[command.index("--layout") + 1])
                for source in self.sources:
                    binary = self.target / "release" / "deps" / f"{source.stem}-0123456789abcdef"
                    binary.write_bytes(f"layout {k}".encode())
                    binary.chmod(0o755)
                    self.last_build = binary.stat().st_mtime
                if k == fail_at:
                    raise subprocess.CalledProcessError(1, command)
            return subprocess.CompletedProcess(command, 0)

        return run

    def measure(self, fail_at: int | None) -> None:
        argv = ["--layouts", "3", "--output", str(self.out), "--repo", str(self.tree)]
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.dict(
            os.environ, {"CARGO_TARGET_DIR": str(self.target)}
        ), mock.patch.object(measure.subprocess, "run", side_effect=self.stand_in(fail_at)):
            measure.main(argv)

    def assert_sources_newer_than_the_last_build(self) -> None:
        self.assertGreater(self.last_build, 0)
        for source in self.sources:
            self.assertGreaterEqual(source.stat().st_mtime, self.last_build, source.name)

    def test_a_finished_run_leaves_the_sources_newer_than_its_last_relink_1346(self) -> None:
        self.measure(None)
        self.assertEqual((self.out / "bin" / "alpha-L2").read_bytes(), b"layout 2")
        self.assert_sources_newer_than_the_last_build()

    def test_a_failed_run_leaves_the_sources_newer_than_its_last_relink_1346(self) -> None:
        with self.assertRaises(subprocess.CalledProcessError):
            self.measure(2)
        self.assert_sources_newer_than_the_last_build()


class WrapperArguments(unittest.TestCase):
    """The compiler wrapper adds the order file of the crate compiled, and nothing else."""

    def test_the_wrapper_adds_one_order_file_1346(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "alpha.order").write_text("_main\n", encoding="utf-8")
            argv = ["rustc", "--crate-name", "alpha", "benches/alpha.rs"]
            self.assertEqual(
                rustc_order.arguments(argv, folder),
                [*argv, "-C", f"link-arg=-Wl,-order_file,{os.path.join(folder, 'alpha.order')}"],
            )
            other = ["rustc", "--crate-name", "beta", "benches/beta.rs"]
            self.assertEqual(rustc_order.arguments(other, folder), other)
            self.assertEqual(rustc_order.arguments(argv, None), argv)


if __name__ == "__main__":
    unittest.main()

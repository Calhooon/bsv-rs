"""The layout scripts' own tests (#1346): run by `tools/bench-compare/tests/layouts.rs`.

    python3 -B -m unittest discover -s tools/layouts -p 'test_layouts.py'

Nothing is built and no benchmark runs: `measure.py`'s commands are answered by a stand-in.
Every test that reads the platform states it, through `on`, which patches the scripts' own
probes (`sys.platform`, `measure.platform.machine` and the platform `rustc_order.arguments`
takes by default), so no test's result depends on the host it runs on.
"""

from __future__ import annotations

import ast
import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Iterator
from unittest import mock

import measure
import mkorder
import rustc_order

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
SCRIPTS = ("measure.py", "mkorder.py", "rustc_order.py", "test_layouts.py")
# The platforms whose linker takes an order file, each with that linker's option.
LINKERS = (("darwin", "arm64", "-order_file"), ("linux", "x86_64", "--symbol-ordering-file"))


@contextlib.contextmanager
def on(system: str, machine: str) -> Iterator[None]:
    """Runs the block as if on `system` (`sys.platform`) and `machine` (`platform.machine()`):
    `measure.py` reads both, and the compiler wrapper's platform is the default argument of
    `rustc_order.arguments`, bound to `sys.platform` when the script is imported."""
    with mock.patch.object(sys, "platform", system), mock.patch.object(
        measure.platform, "machine", return_value=machine
    ), mock.patch.object(rustc_order.arguments, "__defaults__", (system,)):
        yield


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
        with on("darwin", "arm64"):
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


def artifact(name: str, kind: str, executable: str | None, fresh: bool = True) -> str:
    """One `compiler-artifact` line as cargo writes it, the members `measure.py` reads."""
    return json.dumps(
        {
            "reason": "compiler-artifact",
            "target": {"kind": [kind], "name": name},
            "executable": executable,
            "fresh": fresh,
        }
    )


class CargoAnswer(unittest.TestCase):
    """The bench executables are the ones cargo's JSON answer names, wherever cargo wrote them."""

    def executables(self, fixture: str) -> dict[str, Path]:
        lines = (FIXTURES / fixture).read_text(encoding="utf-8").splitlines()
        return measure.bench_executables(lines)

    def test_the_executables_under_release_deps_are_found_1346(self) -> None:
        # cargo 1.95's answer: the benches under `target/release/deps`.
        self.assertEqual(
            self.executables("cargo-1.95-fresh.jsonl"),
            {
                "beef_stream": Path("/work/target/release/deps/beef_stream-02ef8c9606e3c05c"),
                "hash_bench": Path("/work/target/release/deps/hash_bench-483b5496b2e8f04d"),
            },
        )

    def test_the_executables_under_the_build_folder_are_found_1346(self) -> None:
        # cargo 1.100.1's answer: each bench under `target/release/build/<package>/<hash>/out`.
        self.assertEqual(
            self.executables("cargo-1.100.1-fresh.jsonl"),
            {
                "beef_stream": Path(
                    "/work/target/release/build/bsv-rs/3d5bb2e5d34fe936/out/beef_stream-3d5bb2e5d34fe936"
                ),
                "hash_bench": Path(
                    "/work/target/release/build/bsv-rs/6fbcb581e7ef3569/out/hash_bench-6fbcb581e7ef3569"
                ),
            },
        )

    def test_a_library_and_other_messages_name_no_bench_1346(self) -> None:
        lines = [
            artifact("bsv_rs", "lib", None),
            artifact("bench-compare", "bin", "/t/bench-compare"),
            json.dumps({"reason": "build-finished", "success": True}),
            "not a message",
        ]
        self.assertEqual(measure.bench_executables(lines), {})

    def test_a_line_that_opens_as_json_and_is_none_is_refused_in_words_1346(self) -> None:
        for read in (measure.bench_executables, lambda lines: measure.built_binary(lines, "bench-compare")):
            for line in ("{not json", "{}x", '{"a": 1'):
                with self.assertRaises(SystemExit) as raised:
                    read([line])
                self.assertEqual(
                    str(raised.exception), f"measure.py: cargo answered a line that is no JSON message: {line!r}"
                )

    def test_a_bench_cargo_built_again_is_refused_in_words_1346(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            measure.bench_executables([artifact("hash_bench", "bench", "/t/hash_bench-0", fresh=False)])
        self.assertEqual(
            str(raised.exception),
            "measure.py: cargo built the bench hash_bench again when asked where it is: "
            "the query is not the build that was measured",
        )

    def test_the_query_is_the_measured_arguments_with_no_run_1346(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            record = Path(folder) / "cargo.json"
            args = ["bench", "--locked", "--features", "wallet", "--bench", "hash_bench", "--", "--noplot"]
            record.write_text(json.dumps(args), encoding="utf-8")
            self.assertEqual(
                measure.cargo_query(record),
                [
                    "cargo", "bench", "--locked", "--features", "wallet", "--bench", "hash_bench",
                    "--no-run", "--message-format=json",
                ],
            )
            for bad in ("[]", '["build"]', "{}", "not json"):
                record.write_text(bad, encoding="utf-8")
                with self.assertRaises(SystemExit) as raised:
                    measure.cargo_query(record)
                self.assertTrue(str(raised.exception).startswith("measure.py: "), bad)
            with self.assertRaises(SystemExit) as raised:
                measure.cargo_query(Path(folder) / "absent.json")
            self.assertIn("cannot read the measured cargo arguments", str(raised.exception))


class ComparisonTool(unittest.TestCase):
    """The comparison tool's executable is the one cargo names for its binary target."""

    def test_the_tool_is_the_executable_cargo_names_1346(self) -> None:
        lines = [
            artifact("bench_compare", "lib", None),
            artifact("bench-compare", "bin", "/work/target/debug/bench-compare"),
            artifact("other", "bin", "/work/target/debug/other"),
        ]
        self.assertEqual(measure.built_binary(lines, "bench-compare"), Path("/work/target/debug/bench-compare"))
        self.assertIsNone(measure.built_binary(lines[:1], "bench-compare"))

    def test_a_build_naming_no_tool_is_refused_in_words_1346(self) -> None:
        answer = subprocess.CompletedProcess(["cargo"], 0, stdout=artifact("bench_compare", "lib", None) + "\n")
        with mock.patch.object(measure.subprocess, "run", return_value=answer):
            with self.assertRaises(SystemExit) as raised:
                measure.comparison_tool()
        self.assertEqual(str(raised.exception), "measure.py: cargo named no executable for tools/bench-compare")


class LeavesTheTreeAsBuilt(unittest.TestCase):
    """After a layout run, ended or failed, the next cargo build in the target folder compiles
    the bench crates again: their sources are newer than every binary the run left. The
    executables are taken from cargo's answer in both folders cargo writes them to."""

    def setUp(self) -> None:
        self.scratch = Path(tempfile.mkdtemp(prefix="layouts-test-"))
        self.tree = self.scratch / "tree"
        (self.tree / "benches").mkdir(parents=True)
        self.sources = [self.tree / "benches" / f"{name}.rs" for name in ("alpha", "beta")]
        for source in self.sources:
            source.write_text("fn main() {}\n", encoding="utf-8")
            os.utime(source, (1_000_000, 1_000_000))
        self.target = self.scratch / "target"
        self.out = self.scratch / "out"
        self.last_build = 0.0
        self.build_folder = False
        self.answer_benches = True
        self.relink_unordered = False
        self.commands: list[list[str]] = []
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.tool = self.scratch / "elsewhere" / "bench-compare"

    def tearDown(self) -> None:
        shutil.rmtree(self.scratch)

    def binary(self, name: str) -> Path:
        """Where the stand-in's cargo writes a bench: `release/deps`, or as cargo 1.100 does."""
        if self.build_folder:
            return self.target / "release" / "build" / "tree" / "0123456789abcdef" / "out" / f"{name}-0123456789abcdef"
        return self.target / "release" / "deps" / f"{name}-0123456789abcdef"

    def stand_in(self, fail_at: int | None) -> Any:
        """Answers `measure.py`'s commands: a measure of layout k writes each bench binary with
        k's bytes and records its cargo arguments; the measure of layout `fail_at` then fails,
        as a bench that fails after its build does; the query answers cargo's JSON lines."""

        def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            self.commands.append(list(command))
            self.calls.append((list(command), kwargs))
            if "--measure" in command:
                k = int(command[command.index("--layout") + 1])
                output = Path(command[command.index("--output") + 1])
                output.mkdir(parents=True)
                (output / "cargo.json").write_text(
                    json.dumps(["bench", "--locked", "--bench", "alpha", "--bench", "beta", "--", "--noplot"]),
                    encoding="utf-8",
                )
                for source in self.sources:
                    binary = self.binary(source.stem)
                    binary.parent.mkdir(parents=True, exist_ok=True)
                    # A linker that ignored the order file gives layout 0's bytes again.
                    binary.write_bytes(f"layout {0 if self.relink_unordered else k}".encode())
                    binary.chmod(0o755)
                    self.last_build = binary.stat().st_mtime
                if k == fail_at:
                    raise subprocess.CalledProcessError(1, command)
            if command[:2] == ["cargo", "build"]:
                # A folder no guess reaches: the tool run is the one cargo's answer names.
                tool = artifact("bench-compare", "bin", str(self.tool))
                return subprocess.CompletedProcess(command, 0, stdout=tool + "\n")
            if "--no-run" in command:
                lines = [artifact("tree", "lib", None)]
                if self.answer_benches:
                    lines += [artifact(s.stem, "bench", str(self.binary(s.stem))) for s in self.sources]
                return subprocess.CompletedProcess(command, 0, stdout="\n".join(lines) + "\n")
            return subprocess.CompletedProcess(command, 0)

        return run

    def measure(
        self, fail_at: int | None, target_text: str | None = None, system: tuple[str, str] = ("darwin", "arm64")
    ) -> None:
        argv = ["--layouts", "3", "--output", str(self.out), "--repo", str(self.tree)]
        with on(*system), mock.patch.dict(
            os.environ, {"CARGO_TARGET_DIR": target_text or str(self.target)}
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

    def test_a_run_on_x86_64_linux_measures_every_layout_1346(self) -> None:
        # The hosted A/B's runner: rustc links there with its own lld, which takes an order file.
        self.measure(None, system=("linux", "x86_64"))
        for name in ("alpha", "beta"):
            for k in range(3):
                self.assertEqual((self.out / "bin" / f"{name}-L{k}").read_bytes(), f"layout {k}".encode())
        self.assert_sources_newer_than_the_last_build()

    def test_a_layout_the_linker_left_unordered_is_refused_in_words_1346(self) -> None:
        # A linker that ignores the order file relinks layout 0's bytes: the run stops in words.
        self.relink_unordered = True
        for system, machine, _ in LINKERS:
            with self.subTest(system=system):
                shutil.rmtree(self.out, ignore_errors=True)
                with self.assertRaises(SystemExit) as raised:
                    self.measure(None, system=(system, machine))
                self.assertEqual(str(raised.exception), "measure.py: layout 1 of alpha is layout 0's binary")
                self.assert_sources_newer_than_the_last_build()

    def test_a_failed_run_leaves_the_sources_newer_than_its_last_relink_1346(self) -> None:
        with self.assertRaises(subprocess.CalledProcessError):
            self.measure(2)
        self.assert_sources_newer_than_the_last_build()

    def test_a_run_finds_the_benches_cargo_writes_under_its_build_folder_1346(self) -> None:
        # cargo 1.100 writes no bench under `release/deps`: the run reads where it wrote them.
        self.build_folder = True
        self.measure(None)
        for name in ("alpha", "beta"):
            for k in range(3):
                self.assertEqual((self.out / "bin" / f"{name}-L{k}").read_bytes(), f"layout {k}".encode())
        self.assert_sources_newer_than_the_last_build()

    def test_a_build_naming_no_bench_executable_is_refused_in_words_1346(self) -> None:
        self.answer_benches = False
        with self.assertRaises(SystemExit) as raised:
            self.measure(None)
        self.assertEqual(str(raised.exception), "measure.py: cargo named no bench executable for layout 0")
        self.assert_sources_newer_than_the_last_build()

    def test_the_query_runs_in_the_tree_after_each_measure_and_changes_no_measure_1346(self) -> None:
        self.measure(None)
        measures = [c for c in self.commands if "--measure" in c]
        queries = [c for c in self.commands if "--no-run" in c]
        self.assertEqual([c[c.index("--layout") + 1] for c in measures], ["0", "1", "2"])
        self.assertEqual(len(queries), 3)
        for query in queries:
            self.assertEqual(
                query,
                ["cargo", "bench", "--locked", "--bench", "alpha", "--bench", "beta", "--no-run", "--message-format=json"],
            )
        # Each query follows its measure, and no measure carries an argument of the query.
        order = [("m" if "--measure" in c else "q") for c in self.commands if "--measure" in c or "--no-run" in c]
        self.assertEqual(order, ["m", "q", "m", "q", "m", "q"])
        for command in measures:
            self.assertNotIn("--no-run", command)
            self.assertNotIn("--message-format=json", command)
            # The comparison tool run is the executable cargo named, never a guessed folder.
            self.assertEqual(command[0], str(self.tool))
        build = [c for c in self.commands if c[:2] == ["cargo", "build"]]
        self.assertEqual(len(build), 1)
        self.assertIn("--message-format=json", build[0])
        # Each query runs in the tree, with the target folder and the compiler wrapper the
        # measure was given.
        asked = [kwargs for command, kwargs in self.calls if "--no-run" in command]
        self.assertEqual([kwargs.get("cwd") for kwargs in asked], [self.tree] * 3)
        given = [kwargs["env"] for command, kwargs in self.calls if "--measure" in command]
        for kwargs, env in zip(asked, given):
            self.assertEqual(kwargs["env"]["CARGO_TARGET_DIR"], str(self.target.resolve()))
            self.assertEqual(kwargs["env"]["CARGO_TARGET_DIR"], env["CARGO_TARGET_DIR"])
            self.assertEqual(kwargs["env"]["RUSTC_WRAPPER"], str(measure.HERE / "rustc_order.py"))
            self.assertEqual(kwargs["env"]["RUSTC_WRAPPER"], env["RUSTC_WRAPPER"])

    def test_a_relative_target_folder_is_one_folder_for_the_tool_and_the_query_1346(self) -> None:
        # The query runs in the tree: a relative CARGO_TARGET_DIR read there would name
        # another folder than the one the comparison tool built in.
        here = os.getcwd()
        os.chdir(self.scratch)
        try:
            self.measure(None, target_text="target")
        finally:
            os.chdir(here)
        targets = [kwargs["env"]["CARGO_TARGET_DIR"] for command, kwargs in self.calls if "env" in kwargs]
        self.assertEqual(len(targets), 6)
        self.assertEqual(set(targets), {str(self.target.resolve())})


class WrapperArguments(unittest.TestCase):
    """The compiler wrapper adds the order file of the crate compiled, and nothing else."""

    def test_the_wrapper_adds_one_order_file_1346(self) -> None:
        # Once for each linker, the platform the wrapper reads stated.
        for system, machine, option in LINKERS:
            with self.subTest(system=system), on(system, machine), tempfile.TemporaryDirectory() as folder:
                (Path(folder) / "alpha.order").write_text("main\n", encoding="utf-8")
                argv = ["rustc", "--crate-name", "alpha", "benches/alpha.rs"]
                self.assertEqual(
                    rustc_order.arguments(argv, folder),
                    [*argv, "-C", f"link-arg=-Wl,{option},{os.path.join(folder, 'alpha.order')}"],
                )
                other = ["rustc", "--crate-name", "beta", "benches/beta.rs"]
                self.assertEqual(rustc_order.arguments(other, folder), other)
                self.assertEqual(rustc_order.arguments(argv, None), argv)

    def test_the_wrapper_cargo_runs_execs_with_its_platforms_option_1346(self) -> None:
        # `main`, as cargo calls it, on each linker's platform; another platform is refused.
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "alpha.order").write_text("main\n", encoding="utf-8")
            order = os.path.join(folder, "alpha.order")
            argv = ["rustc", "--crate-name", "alpha", "benches/alpha.rs"]
            given = mock.patch.object(sys, "argv", ["rustc_order.py", *argv])
            env = mock.patch.dict(os.environ, {"BSV_LAYOUT_ORDER_DIR": folder})
            for system, machine, option in LINKERS:
                with self.subTest(system=system), on(system, machine), given, env, mock.patch.object(
                    rustc_order.os, "execvp"
                ) as execvp:
                    rustc_order.main()
                execvp.assert_called_once_with("rustc", [*argv, "-C", f"link-arg=-Wl,{option},{order}"])
            with on("win32", "amd64"), given, env, mock.patch.object(rustc_order.os, "execvp") as execvp:
                with self.assertRaises(SystemExit) as raised:
                    rustc_order.main()
            self.assertEqual(
                str(raised.exception), "rustc_order.py: no order file is known for the linker of 'win32'"
            )
            execvp.assert_not_called()

    def test_the_order_file_is_each_linkers_own_option_1346(self) -> None:
        # ld64 on macOS; on Linux rustc's own lld, whose option is `--symbol-ordering-file`.
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "alpha.order").write_text("main\n", encoding="utf-8")
            argv = ["rustc", "--crate-name", "alpha", "benches/alpha.rs"]
            order = os.path.join(folder, "alpha.order")
            self.assertEqual(
                rustc_order.arguments(argv, folder, "darwin"),
                [*argv, "-C", f"link-arg=-Wl,-order_file,{order}"],
            )
            for system in ("linux", "linux2"):
                self.assertEqual(
                    rustc_order.arguments(argv, folder, system),
                    [*argv, "-C", f"link-arg=-Wl,--symbol-ordering-file,{order}"],
                )
            with self.assertRaises(SystemExit) as raised:
                rustc_order.arguments(argv, folder, "win32")
            self.assertEqual(
                str(raised.exception), "rustc_order.py: no order file is known for the linker of 'win32'"
            )
            # A call that is handed no order file runs on any platform as it was given.
            self.assertEqual(rustc_order.arguments(["rustc", "-vV"], folder, "win32"), ["rustc", "-vV"])


class Platforms(unittest.TestCase):
    """`measure.py` runs where the linker takes an order file: macOS (ld64) and x86_64 Linux
    (rustc's own lld); every other platform is refused in words before anything is built."""

    def test_macos_and_x86_64_linux_are_admitted_1346(self) -> None:
        for system, machine in (("darwin", "arm64"), ("darwin", "x86_64"), ("linux", "x86_64"), ("linux", "amd64")):
            measure.refuse_another_platform(system, machine)

    def test_another_platform_is_refused_in_words_1346(self) -> None:
        for system, machine in (("linux", "aarch64"), ("win32", "amd64"), ("freebsd14", "amd64")):
            with self.assertRaises(SystemExit) as raised:
                measure.refuse_another_platform(system, machine)
            self.assertEqual(
                str(raised.exception),
                "measure.py: the layouts are drawn with a linker's order file, ld64's on macOS or lld's "
                f"on x86_64 Linux; this is {system} on {machine}",
            )


class TextSymbols(unittest.TestCase):
    """The order file names each symbol as `nm -n` prints it: Mach-O's names with their leading
    underscore, ELF's without one, as each linker's order file reads them."""

    def symbols(self, printed: str) -> list[str]:
        answer = subprocess.CompletedProcess(["nm"], 0, stdout=printed)
        with mock.patch.object(mkorder.subprocess, "run", return_value=answer) as run:
            found = mkorder.text_symbols("/t/alpha")
        self.assertEqual(run.call_args.args[0], ["nm", "-n", "/t/alpha"])
        return found

    def test_elf_names_are_kept_as_printed_1346(self) -> None:
        printed = (
            "                 U memcpy@GLIBC_2.14\n"
            "                 w __gmon_start__\n"
            "0000000000004000 T _start\n"
            "0000000000004030 t deregister_tm_clones\n"
            "0000000000004100 T main\n"
            "0000000000004200 t _ZN5alpha4main17h0123456789abcdefE\n"
            "0000000000005000 R _ZN5alpha5TABLE17h0123456789abcdefE\n"
            "0000000000006000 d _DYNAMIC\n"
        )
        self.assertEqual(
            self.symbols(printed),
            ["_start", "deregister_tm_clones", "main", "_ZN5alpha4main17h0123456789abcdefE"],
        )

    def test_mach_o_names_keep_their_underscore_1346(self) -> None:
        printed = (
            "                 U _memcpy\n"
            "0000000100000460 T __mh_execute_header\n"
            "0000000100001000 t __ZN5alpha4main17h0123456789abcdefE\n"
            "0000000100001100 T _main\n"
        )
        self.assertEqual(
            self.symbols(printed),
            ["__mh_execute_header", "__ZN5alpha4main17h0123456789abcdefE", "_main"],
        )


if __name__ == "__main__":
    unittest.main()

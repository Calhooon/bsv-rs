"""The counts of a speed change's two commits (#1345): the two tools' outputs read, a row run
under a stand-in for valgrind, and the comparison over the cells, each refusal planted.

The tool outputs below are written from the two tools' documented forms (Callgrind's manual,
"Callgrind Format Specification"; DHAT's JSON form, `dhatFileVersion` 2, as `dh_view.html`
reads it), not recorded from a run: valgrind does not run on the host these tests were
written on."""

import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))

import speed_stage1  # noqa: E402

ROOT = speed_stage1.ROOT
A = "a" * 40
B = "b" * 40
ROW = "Script Parsing/Script::from_binary (P2PKH)"
OTHER = "Script Parsing/Script::from_hex (P2PKH)"

CALLGRIND = """# callgrind format
version: 1
creator: callgrind-3.22.0
pid: 4242
cmd:  /runner/target/release/deps/script_bench-0123456789abcdef --bench --test --exact x
part: 1

desc: I1 cache:
desc: D1 cache:
desc: LL cache:

desc: Timerange: Basic block 0 - 99871
desc: Trigger: Program termination

positions: line
events: Ir
summary: 1873

ob=(1) /runner/target/release/deps/script_bench-0123456789abcdef
fl=(1) ???
fn=(1) criterion::bencher::Bencher<M>::iter
0 211
cfn=(2) bsv_rs::script::script::Script::from_binary
calls=1 0
0 1662

totals: 1873
"""


BATCHED_CALLGRIND = CALLGRIND.replace(
    "fn=(1) criterion::bencher::Bencher<M>::iter\n", "fn=(1) criterion::bencher::Bencher<M>::iter_batched\n"
)


def dhat(points: list[tuple[int, int, list[int]]], batched: bool = True) -> str:
    """A DHAT output whose program points are `(blocks, bytes, frames)`; frame 6 is
    `Bencher::iter_batched` when `batched`, else `Bencher::iter_custom`."""
    frames = [
        "[root]",
        "0x48449A3: malloc (in /usr/libexec/valgrind/vgpreload_dhat-amd64-linux.so)",
        "0x1A2B3C: alloc::raw_vec::RawVec<T,A>::grow_one (raw_vec.rs:479)",
        "0x1A2C00: bsv_rs::script::script::Script::from_binary (script.rs:120)",
        "0x1A2D00: criterion::bencher::Bencher<M>::iter (bencher.rs:91)",
        "0x1A2E00: script_bench::bench_parse (script_bench.rs:28)",
        "0x1A2F00: criterion::bencher::Bencher<M>::iter_batched (bencher.rs:262)"
        if batched
        else "0x1A2F00: criterion::bencher::Bencher<M>::iter_custom (bencher.rs:137)",
        "0x1A3000: std::rt::lang_start_internal (rt.rs:164)",
        "0x1A3100: criterion::benchmark_group::BenchmarkGroup<M>::bench_function (benchmark_group.rs:286)",
    ]
    pps = [
        {"tb": nbytes, "tbk": blocks, "tl": 0, "mb": 0, "mbk": 0, "gb": 0, "gbk": 0, "eb": 0, "ebk": 0, "fs": fs}
        for blocks, nbytes, fs in points
    ]
    return json.dumps(
        {
            "dhatFileVersion": 2,
            "mode": "heap",
            "verb": "Allocated",
            "bklt": True,
            "bkacc": True,
            "tu": "instrs",
            "Mtu": "instr",
            "tuth": 10000,
            "cmd": "script_bench --bench --test --exact x",
            "pid": 4242,
            "te": 99871,
            "tg": 51234,
            "pps": pps,
            "ftbl": frames,
        }
    )


def cell(side: str, rows: dict[str, dict[str, list[int]]], bench: str = "script_bench", **over: str) -> dict:
    value = {
        "bench": bench,
        "side": side,
        "sha": B if side == "head" else A,
        "repeats": 2,
        "rustc": "rustc 1.100.1 (0000000 2026-11-26)",
        "valgrind": "valgrind-3.22.0",
        "recipe": "0" * 64,
        "rows": rows,
    }
    value.update(over)
    return value


def counts(instructions: int, blocks: int, nbytes: int, runs: int = 2) -> dict[str, list[int]]:
    return {"instructions": [instructions] * runs, "blocks": [blocks] * runs, "bytes": [nbytes] * runs}


UNCHANGED = {ROW: counts(1873, 2, 50), OTHER: counts(4021, 3, 120)}
# B adds one allocation of 16 bytes to each call of Script::from_binary: the row's routine
# makes one call, so its blocks and bytes move, and the instructions that allocation runs with
# them; the other row does not call it.
PLANTED = {ROW: counts(1960, 3, 66), OTHER: counts(4021, 3, 120)}


class ToolOutputs(unittest.TestCase):
    def test_callgrind_totals_are_read(self) -> None:
        self.assertEqual(speed_stage1.parse_callgrind(CALLGRIND), 1873)

    def test_callgrind_summary_is_read_without_totals(self) -> None:
        text = CALLGRIND.replace("totals: 1873\n", "")
        self.assertEqual(speed_stage1.parse_callgrind(text), 1873)

    def test_callgrind_without_a_total_is_refused(self) -> None:
        text = CALLGRIND.replace("totals: 1873\n", "").replace("summary: 1873\n", "")
        with self.assertRaises(ValueError):
            speed_stage1.parse_callgrind(text)

    def test_dhat_counts_only_the_points_inside_the_routine(self) -> None:
        text = dhat(
            [
                (1, 34, [1, 2, 3, 4, 5]),  # inside Bencher::iter
                (2, 16, [1, 6, 5]),  # inside Bencher::iter_batched
                (7, 4096, [1, 5, 8, 7]),  # the bench's setup, under Criterion but outside the routine
            ]
        )
        self.assertEqual(speed_stage1.parse_dhat(text), (3, 50))

    def test_a_batched_routine_is_named_by_either_tool(self) -> None:
        self.assertFalse(speed_stage1.callgrind_batched(CALLGRIND))
        self.assertTrue(speed_stage1.callgrind_batched(BATCHED_CALLGRIND))
        self.assertFalse(speed_stage1.dhat_batched(dhat([(1, 34, [1, 4])], batched=False)))
        self.assertTrue(speed_stage1.dhat_batched(dhat([(1, 34, [1, 6])])))
        async_form = CALLGRIND.replace("Bencher<M>::iter\n", "AsyncBencher<A,M>::iter_batched_ref\n")
        self.assertTrue(speed_stage1.callgrind_batched(async_form))

    def test_dhat_of_another_version_is_refused(self) -> None:
        text = dhat([]).replace('"dhatFileVersion": 2', '"dhatFileVersion": 1')
        with self.assertRaises(ValueError):
            speed_stage1.parse_dhat(text)

    def test_criterion_list_and_test_mode_are_read(self) -> None:
        listed = speed_stage1.listed(f"{OTHER}: benchmark\n{ROW}: benchmark\n\n")
        self.assertEqual(listed, [OTHER, ROW])
        self.assertTrue(speed_stage1.ran_once(f"Testing {ROW}\nSuccess\n\n", ROW))
        self.assertFalse(speed_stage1.ran_once("", ROW))
        self.assertFalse(speed_stage1.ran_once(f"Testing {ROW}\nSuccess\nTesting {OTHER}\nSuccess\n", ROW))
        self.assertFalse(speed_stage1.ran_once(f"Testing {OTHER}\nSuccess\n", ROW))


class Benches(unittest.TestCase):
    def test_the_tree_s_benches_less_the_excluded(self) -> None:
        manifest = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        names = speed_stage1.bench_names(manifest)
        for excluded in speed_stage1.EXCLUDED:
            self.assertIn(excluded, names, f"{excluded} is excluded but is no bench of the manifest")
        chosen = speed_stage1.chosen_benches(manifest)
        self.assertEqual(chosen, [n for n in names if n not in speed_stage1.EXCLUDED])
        self.assertIn("script_bench", chosen)
        for name in chosen:
            self.assertTrue((ROOT / "benches" / f"{name}.rs").is_file(), name)

    def test_the_outputs_are_printed(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(speed_stage1.main(["benches", "--tree", str(ROOT)]), 0)
        lines = dict(line.split("=", 1) for line in out.getvalue().splitlines())
        self.assertEqual(json.loads(lines["matrix"])["bench"], json.loads(lines["benches"]))
        self.assertEqual(int(lines["count"]), len(json.loads(lines["benches"])))


MANIFEST = """
[[bench]]
name = "hash_bench"

[[bench]]
name = "beef_stream"

[[bench]]
name = "merkle_path"

[[bench]]
name = "numbers_large"
"""


class BenchesInput(unittest.TestCase):
    """The `benches` input: the named bench targets alone, empty every one, an unknown name
    refused before any job starts in words naming the targets that exist."""

    def plan(self, only: str) -> tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "Cargo.toml").write_text(MANIFEST, encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), mock.patch.object(sys, "stderr", err):
                code = speed_stage1.main(["benches", "--tree", folder, "--only", only])
        return code, out.getvalue(), err.getvalue()

    def test_the_filter_keeps_exactly_the_named_targets(self) -> None:
        self.assertEqual(
            speed_stage1.selected_benches(MANIFEST, "merkle_path;beef_stream"),
            (["beef_stream", "merkle_path"], ["hash_bench"]),
        )
        self.assertEqual(
            speed_stage1.selected_benches(MANIFEST, " merkle_path ;\nmerkle_path; "),
            (["merkle_path"], ["hash_bench", "beef_stream"]),
        )
        code, out, _ = self.plan("merkle_path;beef_stream")
        self.assertEqual(code, 0)
        lines = dict(line.split("=", 1) for line in out.splitlines())
        self.assertEqual(json.loads(lines["matrix"]), {"bench": ["beef_stream", "merkle_path"]})
        self.assertEqual(json.loads(lines["benches"]), ["beef_stream", "merkle_path"])
        self.assertEqual(json.loads(lines["not_run"]), ["hash_bench"])
        self.assertEqual(lines["count"], "2")

    def test_a_line_break_separates_the_names(self) -> None:
        self.assertEqual(
            speed_stage1.selected_benches(MANIFEST, "merkle_path\nbeef_stream"),
            (["beef_stream", "merkle_path"], ["hash_bench"]),
        )

    def test_a_name_given_twice_is_refused_once(self) -> None:
        with self.assertRaises(ValueError) as refusal:
            speed_stage1.selected_benches(MANIFEST, "nope;nope")
        self.assertEqual(str(refusal.exception).count("`nope`"), 1)

    def test_a_name_opening_with_a_dash_is_refused_in_the_workflows_words(self) -> None:
        # the plan passes the input as `--only="$ONLY"`, so a value opening with a dash reaches
        # the refusal and not the argument parser
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "Cargo.toml").write_text(MANIFEST, encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), mock.patch.object(sys, "stderr", err):
                code = speed_stage1.main(["benches", "--tree", folder, "--only=-merkle_path"])
        self.assertEqual(code, 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("::error::the benches input is refused: `-merkle_path` names no bench target", err.getvalue())

    def test_an_unknown_name_is_refused_naming_the_targets(self) -> None:
        with self.assertRaises(ValueError) as refusal:
            speed_stage1.selected_benches(MANIFEST, "merkle_path;merkle_paths")
        self.assertIn("`merkle_paths` names no bench target of the manifest", str(refusal.exception))
        self.assertIn("The bench targets are: hash_bench, beef_stream, merkle_path", str(refusal.exception))
        code, out, err = self.plan("merkle_paths")
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("::error::the benches input is refused: `merkle_paths` names no bench target", err)
        self.assertIn("hash_bench, beef_stream, merkle_path", err)

    def test_an_excluded_bench_is_refused_with_its_reason(self) -> None:
        code, out, err = self.plan("numbers_large")
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn(f"`numbers_large` is a bench this stage reads no row of: {speed_stage1.EXCLUDED['numbers_large']}", err)

    def test_empty_means_every_target(self) -> None:
        for only in ("", " ; \n"):
            self.assertEqual(
                speed_stage1.selected_benches(MANIFEST, only),
                (speed_stage1.chosen_benches(MANIFEST), []),
            )
        code, out, _ = self.plan("")
        self.assertEqual(code, 0)
        lines = dict(line.split("=", 1) for line in out.splitlines())
        self.assertEqual(json.loads(lines["benches"]), ["hash_bench", "beef_stream", "merkle_path"])
        self.assertEqual(json.loads(lines["not_run"]), [])

    def test_the_comparison_names_the_targets_it_did_not_run(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            cells = Path(folder) / "cells"
            cells.mkdir()
            for side in speed_stage1.SIDES:
                (cells / f"{side}.json").write_text(json.dumps(cell(side, UNCHANGED)), encoding="utf-8")
            output = Path(folder) / "stage1.json"
            argv = ["compare", "--cells", str(cells), "--base", A, "--head", B, "--benches", '["script_bench"]']
            argv += ["--not-run", '["hash_bench","merkle_path"]', "--output", str(output)]
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(speed_stage1.main(argv), 0)
            self.assertIn("NOT RUN hash_bench: the benches input does not name it", out.getvalue())
            self.assertIn("NOT RUN merkle_path: the benches input does not name it", out.getvalue())
            record = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(record["not_run"], ["hash_bench", "merkle_path"])
            self.assertEqual(record["benches"], ["script_bench"])
            self.assertEqual(record["refused"], [])

    def test_a_claimed_row_of_a_bench_not_run_is_named(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            cells = Path(folder) / "cells"
            cells.mkdir()
            for side in speed_stage1.SIDES:
                (cells / f"{side}.json").write_text(json.dumps(cell(side, UNCHANGED)), encoding="utf-8")
            output = Path(folder) / "stage1.json"
            elsewhere = "merkle_path/compute_root (depth 20)"
            argv = ["compare", "--cells", str(cells), "--base", A, "--head", B, "--benches", '["script_bench"]']
            argv += ["--not-run", '["merkle_path"]', "--rows", f"{ROW}; {elsewhere}", "--output", str(output)]
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(speed_stage1.main(argv), 0)
            self.assertIn(f"NOT READ {elsewhere}: the rows input claims it and no counted bench holds it", out.getvalue())
            self.assertNotIn(f"NOT READ {ROW}", out.getvalue())
            record = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(record["claimed_not_read"], [elsewhere])


class RunRow(unittest.TestCase):
    """One row run under a stand-in for valgrind on PATH, which writes the tool's documented
    output where it is told to and prints what Criterion's test mode prints."""

    def setUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        (self.root / "callgrind.fixture").write_text(CALLGRIND, encoding="utf-8")
        (self.root / "dhat.fixture").write_text(dhat([(1, 34, [1, 4]), (5, 500, [1, 7])], batched=False), encoding="utf-8")
        (self.root / "callgrind.batched.fixture").write_text(BATCHED_CALLGRIND, encoding="utf-8")
        (self.root / "dhat.batched.fixture").write_text(dhat([(2, 64, [1, 6]), (5, 500, [1, 7])]), encoding="utf-8")
        fake = self.root / "bin" / "valgrind"
        fake.parent.mkdir()
        # the tool's arguments pinned by value: a toggle, a stack depth or a test-mode call
        # other than these fails the stand-in, and so the test that runs it
        fake.write_text(
            "#!/usr/bin/env python3\n"
            "import sys, shutil\n"
            f"root = {str(self.root)!r}\n"
            "import os\n"
            "args = sys.argv[1:]\n"
            "assert args[0] == '--quiet', args\n"
            "assert os.environ.get('SETARCH_SAW') == '-R', 'not run under setarch -R'\n"
            "assert os.environ['LD_PRELOAD'].endswith('entropy.so'), os.environ\n"
            "assert 'RUNNER_NAME' not in os.environ, 'the runner environment reached the counted process'\n"
            "assert os.environ['BSV_SCRIPT_CORPUS'] == '/corpus/seed', os.environ\n"
            "out = [a.split('=', 1)[1] for a in args if a.startswith(('--callgrind-out-file=', '--dhat-out-file='))][0]\n"
            "tool = 'callgrind' if '--tool=callgrind' in args else 'dhat'\n"
            "assert tool == 'dhat' or '--toggle-collect=*criterion::bencher::*Bencher*::iter*' in args, args\n"
            "assert tool == 'callgrind' or '--num-callers=500' in args, args\n"
            "assert args[-4:-1] == ['--bench', '--test', '--exact'], args\n"
            "row = args[-1]\n"
            "kind = '.batched' if row.startswith('batched') else ''\n"
            "shutil.copy(f'{root}/{tool}{kind}.fixture', out)\n"
            "print(f'Testing {row}')\n"
            "print('Success' if row != 'broken' else 'panicked')\n"
            "sys.exit(3 if row == 'exits' else 0)\n",
            encoding="utf-8",
        )
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        # a stand-in for setarch: the machine, then `-R`, then the command it runs
        setarch = fake.parent / "setarch"
        setarch.write_text('#!/bin/sh\n[ "$2" = -R ] || exit 9\nSETARCH_SAW=-R\nexport SETARCH_SAW\nshift 2\nexec "$@"\n', encoding="utf-8")
        setarch.chmod(setarch.stat().st_mode | stat.S_IXUSR)
        environ = {"RUNNER_NAME": "GitHub Actions 7", "BSV_SCRIPT_CORPUS": "/corpus/seed", "SIDE": "base"}
        self.env = speed_stage1.counted_env(environ, self.root / "scratch" / "entropy.so")
        self.path = os.environ["PATH"]
        os.environ["PATH"] = f"{fake.parent}{os.pathsep}{self.path}"

    def tearDown(self) -> None:
        os.environ["PATH"] = self.path
        self.dir.cleanup()

    def test_both_tools_give_their_counts(self) -> None:
        exe = self.root / "script_bench"
        scratch = self.root / "scratch"
        scratch.mkdir()
        got = speed_stage1.run_row(self.root, exe, ROW, scratch, "callgrind", self.env)
        self.assertEqual(got, ({"instructions": 1873}, False))
        got = speed_stage1.run_row(self.root, exe, ROW, scratch, "dhat", self.env)
        self.assertEqual(got, ({"blocks": 1, "bytes": 34}, False))

    def test_a_batched_row_is_marked_by_both_tools(self) -> None:
        scratch = self.root / "scratch"
        scratch.mkdir()
        got = speed_stage1.run_row(self.root, self.root / "x", "batched/row", scratch, "callgrind", self.env)
        self.assertEqual(got, ({"instructions": 1873}, True))
        got = speed_stage1.run_row(self.root, self.root / "x", "batched/row", scratch, "dhat", self.env)
        self.assertEqual(got, ({"blocks": 2, "bytes": 64}, True))

    def test_a_routine_callgrind_never_counted_is_refused(self) -> None:
        text = CALLGRIND.replace("summary: 1873", "summary: 0").replace("totals: 1873", "totals: 0")
        (self.root / "callgrind.fixture").write_text(text, encoding="utf-8")
        scratch = self.root / "scratch"
        scratch.mkdir()
        with self.assertRaises(RuntimeError):
            speed_stage1.run_row(self.root, self.root / "x", ROW, scratch, "callgrind", self.env)

    def test_a_row_that_did_not_run_once_is_refused(self) -> None:
        scratch = self.root / "scratch"
        scratch.mkdir()
        with self.assertRaises(RuntimeError):
            speed_stage1.run_row(self.root, self.root / "x", "broken", scratch, "dhat", self.env)

    def test_a_row_whose_process_failed_is_refused(self) -> None:
        scratch = self.root / "scratch"
        scratch.mkdir()
        with self.assertRaises(RuntimeError):
            speed_stage1.run_row(self.root, self.root / "x", "exits", scratch, "dhat", self.env)

    def test_measure_writes_one_cell_with_every_run(self) -> None:
        tree = self.root / "tree"
        tree.mkdir()
        (tree / "Cargo.toml").write_text('[package]\nname = "x"\n\n[[bench]]\nname = "script_bench"\n', encoding="utf-8")
        exe = self.root / "script_bench"
        exe.write_text(f"#!/bin/sh\nprintf '%s: benchmark\\n' '{ROW}' 'batched/row'\n", encoding="utf-8")
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
        output = self.root / "cell" / "script_bench-head.json"
        argv = ["measure", "--tree", str(tree), "--bench", "script_bench", "--side", "head", "--sha", B]
        argv += ["--repeats", "3", "--scratch", str(self.root / "scratch"), "--output", str(output)]
        with (
            mock.patch.object(speed_stage1, "build", return_value=exe) as build,
            mock.patch.object(speed_stage1, "build_shim") as shim,
            mock.patch.object(speed_stage1, "version", side_effect=lambda command: f"{command[0]} 1"),
            mock.patch.dict(os.environ, {"PATH": os.environ["PATH"], "BSV_SCRIPT_CORPUS": "/corpus/seed"}, clear=True),
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(speed_stage1.main(argv), 0)
        build.assert_called_once_with(tree, "script_bench")
        shim.assert_called_once_with(self.root / "scratch")
        got = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual((got["bench"], got["side"], got["sha"], got["repeats"]), ("script_bench", "head", B, 3))
        self.assertEqual((got["rustc"], got["valgrind"]), ("rustc 1", "valgrind 1"))
        self.assertEqual(got["rows"][ROW], counts(1873, 1, 34, runs=3))
        self.assertEqual(got["rows"]["batched/row"], counts(1873, 2, 64, runs=3))
        self.assertEqual(got["setup_counted"], ["batched/row"])
        self.assertEqual(got["recipe"], speed_stage1.recipe(speed_stage1.counted_env({"BSV_SCRIPT_CORPUS": "/corpus/seed"}, self.root / "scratch" / "entropy.so")))
        self.assertNotIn("absent", got)

        argv[argv.index("script_bench")] = "transaction_sign_verify"
        with (
            mock.patch.object(speed_stage1, "build") as build,
            mock.patch.object(speed_stage1, "version", side_effect=lambda command: f"{command[0]} 1"),
        ):
            self.assertEqual(speed_stage1.main(argv), 0)
        build.assert_not_called()
        got = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual((got["absent"], got["rows"], got["setup_counted"]), (True, {}, []))


class ClaimedRows(unittest.TestCase):
    def test_an_id_holding_spaces_and_commas_is_one_row(self) -> None:
        sighash = "Sighash/compute_sighash (5 inputs, 5 outputs)"
        got = speed_stage1.claimed_rows(f" {ROW} ;{sighash};\n{OTHER}\n;; ")
        self.assertEqual(got, [ROW, sighash, OTHER])
        self.assertEqual(speed_stage1.claimed_rows(""), [])
        self.assertEqual(speed_stage1.claimed_rows(None), [])


class Compare(unittest.TestCase):
    def judge(self, base_rows: dict, head_rows: dict, claimed: list[str] | None = None, **cells: dict) -> dict:
        """A and B as given, and A' reading what A read unless `again_rows` or `again_cell`
        says otherwise."""
        again_rows = cells.get("again_rows", base_rows)
        found = [
            cells.get("base_cell", cell("base", base_rows)),
            cells.get("head_cell", cell("head", head_rows)),
            cells.get("again_cell", cell("again", again_rows)),
        ]
        return speed_stage1.compare(found, A, B, ["script_bench"], claimed or [])

    def test_an_unchanged_pair_names_no_row(self) -> None:
        result = self.judge(UNCHANGED, UNCHANGED)
        self.assertEqual(result["moved"], [])
        self.assertEqual(result["unstable"], [])
        self.assertEqual(result["refused"], [])
        self.assertEqual(result["verdict"], "read")
        self.assertEqual(sorted(result["rows"]), sorted(UNCHANGED))
        self.assertEqual(result["rows"][ROW]["status"], {"instructions": "same", "blocks": "same", "bytes": "same"})

    def test_a_planted_allocation_names_its_row(self) -> None:
        result = self.judge(UNCHANGED, PLANTED)
        self.assertEqual(result["moved"], [ROW])
        self.assertEqual(result["rows"][ROW]["status"]["blocks"], "moved")
        self.assertEqual(result["rows"][ROW]["status"]["bytes"], "moved")
        self.assertEqual(result["rows"][OTHER]["status"]["blocks"], "same")
        self.assertEqual(result["moved_unclaimed"], [ROW])
        self.assertEqual(result["refused"], [])

    def test_one_allocation_alone_is_named(self) -> None:
        planted = {ROW: {"instructions": [1873, 1873], "blocks": [3, 3], "bytes": [50, 50]}, OTHER: UNCHANGED[OTHER]}
        result = self.judge(UNCHANGED, planted)
        self.assertEqual(result["moved"], [ROW])
        self.assertEqual(result["rows"][ROW]["status"], {"instructions": "same", "blocks": "moved", "bytes": "same"})

    def test_a_claimed_row_is_not_unclaimed(self) -> None:
        result = self.judge(UNCHANGED, PLANTED, claimed=[ROW])
        self.assertEqual(result["moved"], [ROW])
        self.assertEqual(result["moved_unclaimed"], [])

    def test_a_row_missing_on_one_side_is_refused(self) -> None:
        result = self.judge(UNCHANGED, {ROW: UNCHANGED[ROW]})
        self.assertEqual(result["verdict"], "refused")
        self.assertIn(f"{OTHER}: not read on B", result["refused"])
        result = self.judge({ROW: UNCHANGED[ROW]}, UNCHANGED, again_rows=UNCHANGED)
        self.assertIn(f"{OTHER}: not read on A", result["refused"])
        self.assertNotIn(OTHER, result["rows"])

    def test_a_bench_absent_on_one_side_refuses_its_rows(self) -> None:
        result = self.judge({}, UNCHANGED, base_cell=cell("base", {}, absent="true"), again_rows=UNCHANGED)
        self.assertEqual(result["verdict"], "refused")
        self.assertEqual(len(result["refused"]), 2)

    def test_a_count_that_disagrees_with_itself_is_unstable_not_moved(self) -> None:
        noisy = {ROW: {"instructions": [1873, 1874], "blocks": [2, 2], "bytes": [50, 50]}, OTHER: UNCHANGED[OTHER]}
        result = self.judge(noisy, UNCHANGED)
        self.assertEqual(result["moved"], [])
        self.assertEqual(result["unstable"], [ROW])
        self.assertEqual(result["rows"][ROW]["status"]["instructions"], "unstable")
        self.assertEqual(result["refused"], [])
        result = self.judge(UNCHANGED, noisy)
        self.assertEqual((result["moved"], result["unstable"]), ([], [ROW]))

    def test_two_cells_of_one_bench_and_side_are_refused(self) -> None:
        found = [cell("base", UNCHANGED), cell("base", UNCHANGED), cell("head", UNCHANGED), cell("again", UNCHANGED)]
        result = speed_stage1.compare(found, A, B, ["script_bench"], [])
        self.assertIn("script_bench on base: 2 cells, not one", result["refused"])

    def test_a_row_two_benches_read_is_refused_not_overwritten(self) -> None:
        found = [
            cell("base", UNCHANGED),
            cell("head", UNCHANGED),
            cell("base", {ROW: PLANTED[ROW]}, bench="other_bench"),
            cell("head", {ROW: PLANTED[ROW]}, bench="other_bench"),
            cell("again", UNCHANGED),
            cell("again", {ROW: PLANTED[ROW]}, bench="other_bench"),
        ]
        result = speed_stage1.compare(found, A, B, ["script_bench", "other_bench"], [])
        self.assertEqual(result["verdict"], "refused")
        self.assertIn(f"{ROW} on base: read in two benches", result["refused"])
        self.assertIn(f"{ROW} on head: read in two benches", result["refused"])

    def test_a_row_that_counts_its_setup_is_named(self) -> None:
        head = cell("head", UNCHANGED, setup_counted=[OTHER])  # type: ignore[arg-type]
        result = self.judge(UNCHANGED, UNCHANGED, head_cell=head)
        self.assertEqual(result["setup_counted"], [OTHER])
        self.assertTrue(result["rows"][OTHER]["setup_counted"])
        self.assertFalse(result["rows"][ROW]["setup_counted"])
        self.assertEqual(result["refused"], [])

    def test_a_missing_cell_is_refused(self) -> None:
        result = speed_stage1.compare([cell("base", UNCHANGED), cell("again", UNCHANGED)], A, B, ["script_bench"], [])
        self.assertIn("script_bench on head: 0 cells, not one", result["refused"])

    def test_a_cell_of_another_commit_is_refused(self) -> None:
        result = self.judge(UNCHANGED, UNCHANGED, head_cell=cell("head", UNCHANGED, sha=A))
        self.assertIn(f"script_bench on head: read at {A}, not {B}", result["refused"])

    def test_cells_read_with_another_toolchain_or_valgrind_are_refused(self) -> None:
        result = self.judge(UNCHANGED, UNCHANGED, head_cell=cell("head", UNCHANGED, rustc="rustc 1.101.0"))
        self.assertTrue(any("more than one rustc" in r for r in result["refused"]))
        result = self.judge(UNCHANGED, UNCHANGED, head_cell=cell("head", UNCHANGED, valgrind="valgrind-3.23.0"))
        self.assertTrue(any("more than one valgrind" in r for r in result["refused"]))

    def test_the_command_writes_stage1_and_exits_by_its_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            cells = Path(folder) / "cells"
            cells.mkdir()
            (cells / "base.json").write_text(json.dumps(cell("base", UNCHANGED)), encoding="utf-8")
            (cells / "head.json").write_text(json.dumps(cell("head", PLANTED)), encoding="utf-8")
            (cells / "again.json").write_text(json.dumps(cell("again", UNCHANGED)), encoding="utf-8")
            output = Path(folder) / "out" / "stage1.json"
            args = ["compare", "--cells", str(cells), "--base", A, "--head", B, "--benches", '["script_bench"]']
            out = io.StringIO()
            with redirect_stdout(out):
                code = speed_stage1.main([*args, "--output", str(output)])
            self.assertEqual(code, 0)
            self.assertIn(f"MOVED {ROW}: instructions 1873 to 1960, blocks 2 to 3, bytes 50 to 66 (not claimed)", out.getvalue())
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["moved"], [ROW])

            # the claimed rows as the workflow's input gives them, an id holding spaces
            out = io.StringIO()
            with redirect_stdout(out):
                code = speed_stage1.main([*args, "--rows", f"x; {ROW}", "--output", str(output)])
            self.assertEqual(code, 0)
            self.assertIn(f"MOVED {ROW}: instructions 1873 to 1960, blocks 2 to 3, bytes 50 to 66\n", out.getvalue())
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["claimed"], ["x", ROW])

            (cells / "head.json").write_text(json.dumps(cell("head", {ROW: PLANTED[ROW]})), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = speed_stage1.main([*args, "--output", str(output)])
            self.assertEqual(code, 1)
            self.assertIn(f"::error::refused: {OTHER}: not read on B", out.getvalue())


class OneRecipe(unittest.TestCase):
    """Every side's counted process is given the same environment, the same command and the
    same entropy: without them a row whose routine reads a key its process drew counted one
    of a few values a run, and A against A named rows as moved."""

    def test_the_counted_environment_is_written_whole(self) -> None:
        environ = {
            "BSV_SCRIPT_CORPUS": "/w/corpus/seed",
            "CARGO_TARGET_DIR": "/w/target",
            "RUNNER_NAME": "GitHub Actions 1000012345",
            "SIDE": "again",
            "SHA": A,
            "PATH": "/opt/hostedtoolcache/x:/usr/bin",
        }
        env = speed_stage1.counted_env(environ, Path("/t/scratch/entropy.so"))
        self.assertEqual(
            env,
            {
                "PATH": "/usr/bin:/bin",
                "HOME": "/nonexistent",
                "LC_ALL": "C",
                "BSV_SCRIPT_CORPUS": "/w/corpus/seed",
                "CARGO_TARGET_DIR": "/w/target",
                "LD_PRELOAD": "/t/scratch/entropy.so",
            },
        )

    def test_the_counted_command_runs_valgrind_without_address_randomization(self) -> None:
        command = speed_stage1.counted_command("/usr/bin/setarch", "/usr/bin/valgrind", ["--tool=dhat"], Path("/x/b"), ROW)
        self.assertEqual(command[0], "/usr/bin/setarch")
        self.assertEqual(command[2:5], ["-R", "/usr/bin/valgrind", "--quiet"])
        self.assertEqual(command[-5:], ["/x/b", "--bench", "--test", "--exact", ROW])

    def test_the_recipe_names_the_environment_and_the_entropy(self) -> None:
        env = speed_stage1.counted_env({}, Path("/t/entropy.so"))
        self.assertEqual(speed_stage1.recipe(env), speed_stage1.recipe(dict(env)))
        self.assertNotEqual(speed_stage1.recipe(env), speed_stage1.recipe({**env, "SIDE": "base"}))
        self.assertNotEqual(speed_stage1.recipe(env), speed_stage1.recipe(env, speed_stage1.ENTROPY_SHIM + " "))

    @unittest.skipIf(shutil.which("cc") is None, "no C compiler")
    def test_the_entropy_library_gives_every_process_the_same_stream(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            library = speed_stage1.build_shim(Path(folder))
            probe = (
                "import ctypes, sys\n"
                "lib = ctypes.CDLL(sys.argv[1])\n"
                "out = []\n"
                "for n in (0, 5, 32, 64):\n"
                "    buf = ctypes.create_string_buffer(n)\n"
                "    assert lib.getrandom(buf, ctypes.c_size_t(n), ctypes.c_uint(0)) == n\n"
                "    out.append(buf.raw.hex())\n"
                "buf = ctypes.create_string_buffer(32)\n"
                "assert lib.getentropy(buf, ctypes.c_size_t(32)) == 0\n"
                "out.append(buf.raw.hex())\n"
                "assert lib.getentropy(buf, ctypes.c_size_t(257)) == -1\n"
                "print(' '.join(out))\n"
            )
            runs = [
                subprocess.run([sys.executable, "-I", "-c", probe, str(library)], check=True, stdout=subprocess.PIPE, text=True).stdout
                for _ in range(2)
            ]
        self.assertEqual(runs[0], runs[1])
        draws = runs[0].split()
        self.assertEqual([len(d) for d in draws], [10, 64, 128, 64])
        # one stream: each draw is new bytes, none of them all zero
        self.assertEqual(len(set(draws)), len(draws))
        self.assertTrue(all(set(d) != {"0"} for d in draws))

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("cc") is not None, "the preload is read on Linux with a C compiler")
    def test_the_preloaded_library_answers_a_dlsym_lookup_of_getrandom(self) -> None:
        probe_source = (
            "#define _GNU_SOURCE\n"
            "#include <dlfcn.h>\n"
            "#include <stdio.h>\n"
            "#include <sys/types.h>\n"
            "typedef ssize_t (*draw_fn)(void *, size_t, unsigned int);\n"
            "int main(void) {\n"
            "    draw_fn draw = (draw_fn)dlsym(RTLD_DEFAULT, \"getrandom\");\n"
            "    unsigned char buf[32];\n"
            "    if (draw == NULL || draw(buf, sizeof buf, 0) != (ssize_t)sizeof buf) return 1;\n"
            "    for (size_t i = 0; i < sizeof buf; i++) printf(\"%02x\", buf[i]);\n"
            "    printf(\"\\n\");\n"
            "    return 0;\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as folder:
            library = speed_stage1.build_shim(Path(folder))
            source = Path(folder) / "probe.c"
            source.write_text(probe_source, encoding="utf-8")
            probe = Path(folder) / "probe"
            subprocess.run(["cc", "-o", str(probe), str(source), "-ldl"], check=True)
            runs = [
                subprocess.run([str(probe)], check=True, stdout=subprocess.PIPE, text=True, env={"LD_PRELOAD": str(library)}).stdout.strip()
                for _ in range(2)
            ]
            shim = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    "import ctypes, sys\n"
                    "lib = ctypes.CDLL(sys.argv[1])\n"
                    "buf = ctypes.create_string_buffer(32)\n"
                    "assert lib.getrandom(buf, ctypes.c_size_t(32), ctypes.c_uint(0)) == 32\n"
                    "print(buf.raw.hex())\n",
                    str(library),
                ],
                check=True,
                stdout=subprocess.PIPE,
                text=True,
            ).stdout.strip()
        self.assertEqual(runs[0], runs[1])
        self.assertEqual(runs[0], shim)


class SecondCountOfA(unittest.TestCase):
    """A is counted a second time, A' (`again`), by the same recipe on a runner of its own: a
    count A and A' read differently is unstable, never moved and never same."""

    def judge(self, base: dict, head: dict, again: dict, claimed: list[str] | None = None) -> dict:
        found = [cell("base", base), cell("head", head), cell("again", again)]
        return speed_stage1.compare(found, A, B, ["script_bench"], claimed or [])

    def test_a_count_a_and_a_prime_disagree_on_is_unstable_not_moved(self) -> None:
        # each side equal to itself over its two runs, A' one block more than A: as A against A
        # read a row whose routine drew its key in its process
        again = {ROW: counts(1873, 3, 50), OTHER: UNCHANGED[OTHER]}
        result = self.judge(UNCHANGED, again, again)
        self.assertEqual(result["moved"], [])
        self.assertEqual(result["unstable"], [ROW])
        self.assertEqual(result["rows"][ROW]["status"]["blocks"], "unstable")
        self.assertEqual(result["rows"][ROW]["again"], again[ROW])
        self.assertEqual(result["refused"], [])

    def test_a_count_a_and_a_prime_disagree_on_is_never_same(self) -> None:
        again = {ROW: counts(1873, 3, 50), OTHER: UNCHANGED[OTHER]}
        result = self.judge(UNCHANGED, UNCHANGED, again)
        self.assertEqual(result["rows"][ROW]["status"]["blocks"], "unstable")
        self.assertEqual(result["unstable"], [ROW])

    def test_a_count_a_prime_disagrees_with_itself_on_is_unstable(self) -> None:
        again = {ROW: {"instructions": [1873, 1874], "blocks": [2, 2], "bytes": [50, 50]}, OTHER: UNCHANGED[OTHER]}
        result = self.judge(UNCHANGED, PLANTED, again)
        self.assertEqual(result["rows"][ROW]["status"]["instructions"], "unstable")
        self.assertEqual(result["rows"][ROW]["status"]["blocks"], "moved")

    def test_a_planted_change_still_names_its_row_beside_a_prime(self) -> None:
        result = self.judge(UNCHANGED, PLANTED, UNCHANGED)
        self.assertEqual(result["moved"], [ROW])
        self.assertEqual(result["unstable"], [])

    def test_a_claimed_row_that_is_unstable_cannot_be_judged(self) -> None:
        again = {ROW: counts(1873, 3, 50), OTHER: UNCHANGED[OTHER]}
        result = self.judge(UNCHANGED, PLANTED, again, claimed=[ROW, OTHER])
        self.assertEqual(result["cannot_judge"], [ROW])
        self.assertEqual(result["moved"], [])
        with tempfile.TemporaryDirectory() as folder:
            cells = Path(folder) / "cells"
            cells.mkdir()
            for side, rows in (("base", UNCHANGED), ("head", PLANTED), ("again", again)):
                (cells / f"{side}.json").write_text(json.dumps(cell(side, rows)), encoding="utf-8")
            args = ["compare", "--cells", str(cells), "--base", A, "--head", B, "--benches", '["script_bench"]']
            out = io.StringIO()
            with redirect_stdout(out):
                code = speed_stage1.main([*args, "--rows", f"{ROW}; {OTHER}", "--output", str(Path(folder) / "stage1.json")])
        self.assertEqual(code, 0)
        self.assertIn(f"CANNOT JUDGE {ROW}: the change claims this row", out.getvalue())
        self.assertIn(
            f"UNSTABLE {ROW}: instructions A [1873, 1873], A' [1873, 1873], B [1960, 1960] (moved); "
            "blocks A [2, 2], A' [3, 3], B [3, 3] (unstable); bytes A [50, 50], A' [50, 50], B [66, 66] (moved)",
            out.getvalue(),
        )
        self.assertNotIn(f"CANNOT JUDGE {OTHER}", out.getvalue())

    def test_a_prime_missing_or_read_at_another_commit_is_refused(self) -> None:
        result = speed_stage1.compare([cell("base", UNCHANGED), cell("head", UNCHANGED)], A, B, ["script_bench"], [])
        self.assertIn("script_bench on again: 0 cells, not one", result["refused"])
        self.assertEqual(result["verdict"], "refused")
        found = [cell("base", UNCHANGED), cell("head", UNCHANGED), cell("again", UNCHANGED, sha=B)]
        result = speed_stage1.compare(found, A, B, ["script_bench"], [])
        self.assertIn(f"script_bench on again: read at {B}, not {A}", result["refused"])

    def test_a_row_a_prime_lacks_is_refused(self) -> None:
        result = self.judge(UNCHANGED, UNCHANGED, {ROW: UNCHANGED[ROW]})
        self.assertIn(f"{OTHER}: not read on A'", result["refused"])

    def test_cells_of_two_recipes_are_refused(self) -> None:
        found = [cell("base", UNCHANGED), cell("head", UNCHANGED, recipe="1" * 64), cell("again", UNCHANGED)]
        result = speed_stage1.compare(found, A, B, ["script_bench"], [])
        self.assertTrue(any("more than one recipe" in r for r in result["refused"]))


if __name__ == "__main__":
    unittest.main()

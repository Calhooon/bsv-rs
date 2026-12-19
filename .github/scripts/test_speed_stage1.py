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
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))

import speed_guards  # noqa: E402
import speed_stage1  # noqa: E402

# The workflow the script's counts are run by, and the word its `codegen_units` input takes for
# the build as each commit's manifest sets it.
WORKFLOW = Path(__file__).resolve().parents[1] / "workflows" / "speed-stage1.yml"
MANIFEST_WORD = "manifest"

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

# A run that collected everything (`--collect-atstart=yes`, no toggle), as the diagnostic of a
# row that counted nothing runs it: the strings uncompressed, one function the tool could not
# name.
ALL_CALLGRIND = """# callgrind format
version: 1
positions: line
events: Ir
ob=/runner/target/release/deps/memory_bench-0123456789abcdef
fl=???
fn=0x0000000000401000
0 40
fn=std::rt::lang_start_internal
0 90000
cfn=memory_bench::bench_encryption_memory
calls=1 0
0 5000
fn=memory_bench::bench_encryption_memory
0 1500
ob=/usr/lib/x86_64-linux-gnu/libc.so.6
fl=???
fn=__memcpy_avx_unaligned_erms
0 300
totals: 91840
"""

# What `readelf` gives for the stand-in binary: its header, program headers and sections
# (`-hlSW`), its `.comment` strings (`-p .comment`) and its symbol tables (`-sW`).
READELF_HEADERS = """ELF Header:
  Type:                              EXEC (Executable file)
Program Headers:
  LOAD           0x001000 0x0000000000401000 0x0000000000401000 0x002000 0x002000 R E 0x1000
Section Headers:
  [Nr] Name              Type            Address          Off    Size   ES Flg Lk Inf Al
  [ 0]                   NULL            0000000000000000 000000 000000 00      0   0  0
  [ 1] .text             PROGBITS        0000000000401000 001000 002000 00  AX  0   0 16
"""
READELF_COMMENT = """
String dump of section '.comment':
  [     0]  Linker: LLD 20.1.8
  [    13]  rustc version 1.100.1
"""
READELF_SYMBOLS = """
Symbol table '.dynsym' contains 2 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND
     1: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND malloc

Symbol table '.symtab' contains 3 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     1: 0000000000401000    16 FUNC    LOCAL  DEFAULT    1 _RNvCs1_12memory_bench4main
     2: 0000000000402000    32 FUNC    LOCAL  DEFAULT    1 _RINvMNtCs1_9criterion7bencherNtB2_7Bencher4iterE
"""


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


def cell(side: str, rows: dict[str, dict[str, list[int]]], bench: str = "script_bench", **over: object) -> dict:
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


class BinaryReport(unittest.TestCase):
    """The readers of what the tool named and of the binary's own tables."""

    def test_a_callgrind_output_s_functions_and_their_own_counts(self) -> None:
        got = speed_stage1.callgrind_functions(ALL_CALLGRIND)
        self.assertEqual(
            got,
            {
                "0x0000000000401000": 40,
                "std::rt::lang_start_internal": 90000,
                "memory_bench::bench_encryption_memory": 1500,
                "__memcpy_avx_unaligned_erms": 300,
            },
        )
        # compressed names, and a call's inclusive line left out of the caller's own
        compressed = "fn=(1) a\n0 5\ncfn=(2) b\ncalls=1 0\n0 70\nfn=(2)\n0 70\nfn=(1)\n0 1\n"
        self.assertEqual(speed_stage1.callgrind_functions(compressed), {"a": 6, "b": 70})

    def test_a_symbol_folded_onto_criterion_s_frame_is_named(self) -> None:
        iter_symbol = "_RINvMNtCs1_9criterion7bencherNtB2_7Bencher4iterE"
        listing = f"0000000000401000 t main\n0000000000402000 t {iter_symbol}\n0000000000402000 t _RNvCs1_1a6folded\n"
        self.assertEqual(speed_stage1.frame_symbols(listing), [f"0000000000402000 {iter_symbol} (also named _RNvCs1_1a6folded)"])
        self.assertEqual(speed_stage1.frame_symbols("0000000000401000 t main\n"), [])

    def test_the_functions_named_by_object(self) -> None:
        self.assertEqual(
            speed_stage1.callgrind_objects(ALL_CALLGRIND),
            {"/runner/target/release/deps/memory_bench-0123456789abcdef": (2, 1), "/usr/lib/x86_64-linux-gnu/libc.so.6": (1, 0)},
        )
        # compressed: an object or a function named again by its id alone
        compressed = "ob=(1) /b/x\nfn=(1) 0x0000000000401000\n0 5\nob=(2) /lib/c.so\nfn=(2) memcpy\n0 9\nob=(1)\nfn=(3) main\n0 1\nfn=(1)\n0 2\n"
        self.assertEqual(speed_stage1.callgrind_objects(compressed), {"/b/x": (1, 1), "/lib/c.so": (1, 0)})
        self.assertEqual(speed_stage1.callgrind_unnamed(compressed, "x"), [(0x401000, 7)])
        self.assertEqual(speed_stage1.callgrind_unnamed(compressed, "c.so"), [])

    def test_the_binary_s_tables_are_read(self) -> None:
        self.assertEqual(speed_stage1.elf_type(READELF_HEADERS), "EXEC")
        self.assertEqual(speed_stage1.elf_type("  Type:                              DYN (Position-Independent Executable file)\n"), "DYN")
        self.assertEqual(speed_stage1.elf_type(""), "?")
        self.assertEqual(speed_stage1.elf_sections(READELF_HEADERS), [(".text", 0x401000, 0x2000)])
        self.assertEqual(speed_stage1.function_symbol_counts(READELF_SYMBOLS), {".dynsym": 0, ".symtab": 2})

    def test_an_unnamed_address_is_looked_up_in_the_file(self) -> None:
        listing = "0000000000001000 t _RNvCs1_1a4main\n0000000000002000 T _RNvCs1_1a5other\n0000000000003000 d data\n"
        self.assertEqual(speed_stage1.file_symbol(listing, 0x2010), "_RNvCs1_1a5other+0x10")
        self.assertEqual(speed_stage1.file_symbol(listing, 0x3010), "_RNvCs1_1a5other+0x1010")
        self.assertEqual(speed_stage1.file_symbol(listing, 0x10), "no symbol")
        # a position-independent program loaded where the tool loads one: the file address is
        # the address less that base
        self.assertEqual(speed_stage1.file_symbol(listing, 0x10a010 - speed_stage1.PIE_LOAD_BASE), "_RNvCs1_1a5other+0x10")
        self.assertEqual(speed_stage1.section_of([(".text", 0x1000, 0x2000)], 0x2fff), ".text")
        self.assertEqual(speed_stage1.section_of([(".text", 0x1000, 0x2000)], 0x3000), "no section")


class StandInValgrind(unittest.TestCase):
    """A stand-in for valgrind on PATH, which writes the tool's documented output where it is
    told to and prints what Criterion's test mode prints."""

    def setUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        (self.root / "callgrind.fixture").write_text(CALLGRIND, encoding="utf-8")
        (self.root / "dhat.fixture").write_text(dhat([(1, 34, [1, 4]), (5, 500, [1, 7])], batched=False), encoding="utf-8")
        (self.root / "callgrind.batched.fixture").write_text(BATCHED_CALLGRIND, encoding="utf-8")
        (self.root / "dhat.batched.fixture").write_text(dhat([(2, 64, [1, 6]), (5, 500, [1, 7])]), encoding="utf-8")
        (self.root / "callgrind.all.fixture").write_text(ALL_CALLGRIND, encoding="utf-8")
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
            "everything = '--collect-atstart=yes' in args\n"
            "assert (args[0] == '--quiet') != (everything or '--tool=none' in args), args\n"
            "assert os.environ.get('SETARCH_SAW') == '-R', 'not run under setarch -R'\n"
            "assert os.environ['LD_PRELOAD'].endswith('entropy.so'), os.environ\n"
            "assert 'RUNNER_NAME' not in os.environ, 'the runner environment reached the counted process'\n"
            "assert os.environ['BSV_SCRIPT_CORPUS'] == '/corpus/seed', os.environ\n"
            "if '--tool=none' in args:\n"
            "    assert args[:3] == ['-v', '--tool=none', '--trace-symtab=yes'], args\n"
            "    assert args[3].startswith('--trace-symtab-patt=*') and args[-2:] == ['--bench', '--list'], args\n"
            "    print('--1-- Reading syms from ' + args[-3], file=sys.stderr)\n"
            "    print('--1--    rec(t) [   1]: val 0x401000, sz 16 main', file=sys.stderr)\n"
            "    print('--1--   rx_map: avma 0x401000 size 8192 foff 4096', file=sys.stderr)\n"
            "    sys.exit(0)\n"
            "out = [a.split('=', 1)[1] for a in args if a.startswith(('--callgrind-out-file=', '--dhat-out-file='))][0]\n"
            "tool = 'callgrind' if '--tool=callgrind' in args else 'dhat'\n"
            "toggles = [a.split('=', 1)[1] for a in args if a.startswith('--toggle-collect=')]\n"
            "assert tool == 'dhat' or toggles == ([] if everything else ['*criterion::bencher::*Bencher*::iter*']), args\n"
            "assert tool == 'callgrind' or '--num-callers=500' in args, args\n"
            "assert args[-4:-1] == ['--bench', '--test', '--exact'], args\n"
            "row = args[-1]\n"
            "kind = '.batched' if row.startswith('batched') else ''\n"
            "shutil.copy(f'{root}/callgrind.all.fixture' if everything else f'{root}/{tool}{kind}.fixture', out)\n"
            "print('warning: the debuginfo of the bench could not be read', file=sys.stderr) if everything else None\n"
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
        # a stand-in for nm: a symbol of Criterion's frame, and a function folded onto its address
        nm = fake.parent / "nm"
        nm.write_text(
            "#!/bin/sh\n"
            "echo '0000000000401000 t _RNvCs1_12memory_bench4main'\n"
            "echo '0000000000402000 t _RINvMNtCs1_9criterion7bencherNtB2_7Bencher4iterE'\n"
            "echo '0000000000402000 t _RNvCs1_12memory_bench6folded'\n",
            encoding="utf-8",
        )
        nm.chmod(nm.stat().st_mode | stat.S_IXUSR)
        # a stand-in for readelf, answering each of the three readings by its option
        for name, text in (("headers", READELF_HEADERS), ("comment", READELF_COMMENT), ("symbols", READELF_SYMBOLS)):
            (self.root / f"readelf.{name}").write_text(text, encoding="utf-8")
        readelf = fake.parent / "readelf"
        readelf.write_text(
            "#!/bin/sh\n"
            f'case "$1" in -hlSW) cat {self.root}/readelf.headers ;; -p) cat {self.root}/readelf.comment ;; -sW) cat {self.root}/readelf.symbols ;; *) exit 9 ;; esac\n',
            encoding="utf-8",
        )
        readelf.chmod(readelf.stat().st_mode | stat.S_IXUSR)
        environ = {"RUNNER_NAME": "GitHub Actions 7", "BSV_SCRIPT_CORPUS": "/corpus/seed", "SIDE": "base"}
        self.env = speed_stage1.counted_env(environ, self.root / "scratch" / "entropy.so")
        self.path = os.environ["PATH"]
        os.environ["PATH"] = f"{fake.parent}{os.pathsep}{self.path}"

    def tearDown(self) -> None:
        os.environ["PATH"] = self.path
        self.dir.cleanup()


class RunRow(StandInValgrind):
    """One row run under the stand-in for valgrind."""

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

    def test_a_row_that_counted_nothing_names_its_own_cause(self) -> None:
        # the diagnostic: the binary's symbols of the frame (one folded onto its address), and
        # the row run again collecting everything, read for what the tool could and could not name
        text = CALLGRIND.replace("summary: 1873", "summary: 0").replace("totals: 1873", "totals: 0")
        (self.root / "callgrind.fixture").write_text(text, encoding="utf-8")
        scratch = self.root / "scratch"
        scratch.mkdir()
        err = io.StringIO()
        exe = self.root / "memory_bench-0123456789abcdef"
        with self.assertRaises(RuntimeError) as raised, redirect_stderr(err):
            speed_stage1.run_row(self.root, exe, ROW, scratch, "callgrind", self.env)
        said = str(raised.exception)
        self.assertIn("counted no instruction inside `*criterion::bencher::*Bencher*::iter*`", said)
        self.assertIn("the binary's symbols of the frame: 1", said)
        self.assertIn("0000000000402000 _RINvMNtCs1_9criterion7bencherNtB2_7Bencher4iterE (also named _RNvCs1_12memory_bench6folded)", said)
        self.assertIn("the row run again collecting everything: exit 0", said)
        self.assertIn("functions named 3, unnamed (an address in place of a name) 1", said)
        self.assertIn("functions the toggle `*criterion::bencher::*Bencher*::iter*` matches: 0", said)
        self.assertIn("  90000 std::rt::lang_start_internal", said)
        self.assertIn("  warning: the debuginfo of the bench could not be read", said)
        self.assertIn("DIAGNOSTIC of", err.getvalue())
        # what settles why the tool names only part of the binary: its layout, its linker, its
        # function symbols against the functions the tool named under it, the tool's reading
        # of its symbols, and the file's own symbol at each address the tool could not name
        self.assertIn("the binary's ELF header, program headers and sections (readelf -hlSW):", said)
        self.assertIn("  LOAD           0x001000 0x0000000000401000 0x0000000000401000 0x002000 0x002000 R E 0x1000", said)
        self.assertIn("  [ 1] .text             PROGBITS        0000000000401000 001000 002000 00  AX  0   0 16", said)
        self.assertIn("the linker and compilers the binary's .comment names: Linker: LLD 20.1.8; rustc version 1.100.1", said)
        self.assertIn("the binary's defined functions by symbol table: .dynsym 0, .symtab 2", said)
        self.assertIn("  /runner/target/release/deps/memory_bench-0123456789abcdef (the binary): named 2, unnamed 1", said)
        self.assertIn("  /usr/lib/x86_64-linux-gnu/libc.so.6: named 1, unnamed 0", said)
        self.assertIn("  0x401000 (40 instructions): file 0x401000 in .text, _RNvCs1_12memory_bench4main+0x0", said)
        # the trace's count is every line the stand-in's process wrote: its own three (one a
        # record) and, on Linux, one line of the loader for each process it starts, since the
        # stand-in's scratch holds no entropy library to preload (macOS's loader prints none);
        # so the count is read against the lines the diagnostic prints, not against a figure
        heading = re.search(r"\(valgrind -v --trace-symtab=yes, exit 0\): (\d+) lines, symbol records \(`rec\(`\) 1; its lines but the records:\n", said)
        assert heading is not None, said
        printed = said[heading.end() :].split("\nthe tool's last words:", 1)[0].splitlines()
        own = [line for line in printed if not line.startswith("  ERROR: ld.so: ")]
        self.assertEqual(own, [f"  --1-- Reading syms from {exe}", "  --1--   rx_map: avma 0x401000 size 8192 foff 4096"])
        self.assertEqual(int(heading.group(1)), len(printed) + 1)
        self.assertIn(f"  --1-- Reading syms from {exe}", said)
        self.assertIn("  --1--   rx_map: avma 0x401000 size 8192 foff 4096", said)
        self.assertNotIn("val 0x401000, sz 16 main", said)

    def test_the_diagnostic_is_printed_once_on_demand_and_moves_no_count(self) -> None:
        tree = self.root / "tree"
        tree.mkdir()
        (tree / "Cargo.toml").write_text('[package]\nname = "x"\n\n[[bench]]\nname = "script_bench"\n', encoding="utf-8")
        exe = self.root / "script_bench"
        exe.write_text(f"#!/bin/sh\nprintf '%s: benchmark\\n' '{ROW}' 'batched/row'\n", encoding="utf-8")
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
        output = self.root / "cell" / "script_bench-head.json"
        argv = ["measure", "--tree", str(tree), "--bench", "script_bench", "--side", "head", "--sha", B]
        argv += ["--scratch", str(self.root / "scratch"), "--output", str(output)]
        cells = []
        for asked in ([], ["--diagnose", "false"], ["--diagnose", "true"]):
            err = io.StringIO()
            with (
                mock.patch.object(speed_stage1, "build", return_value=exe),
                mock.patch.object(speed_stage1, "build_shim"),
                mock.patch.object(speed_stage1, "version", side_effect=lambda command: f"{command[0]} 1"),
                mock.patch.dict(os.environ, {"PATH": os.environ["PATH"], "BSV_SCRIPT_CORPUS": "/corpus/seed"}, clear=True),
                redirect_stdout(io.StringIO()),
                redirect_stderr(err),
            ):
                self.assertEqual(speed_stage1.main(argv + asked), 0)
            cells.append(json.loads(output.read_text(encoding="utf-8")))
            said = err.getvalue()
            if asked != ["--diagnose", "true"]:
                self.assertNotIn("DIAGNOSTIC", said)
        self.assertEqual(cells[0], cells[1])
        self.assertEqual(cells[0], cells[2])
        self.assertEqual(said.count("DIAGNOSTIC of"), 1, said)
        self.assertIn(f"DIAGNOSTIC of {ROW!r}: asked for; counted [1873, 1873] instructions inside `*criterion::bencher::*Bencher*::iter*`", said)
        self.assertIn("the binary's ELF header, program headers and sections (readelf -hlSW):", said)
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            speed_stage1.main(argv + ["--diagnose", "yes"])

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
        build.assert_called_once_with(tree, "script_bench", 1, speed_stage1.DEFAULT_LINK_LAYOUT, speed_stage1.FEATURES)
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


# The rows two release runs counted on B alone (#1348's reading of a release): nine of one bench
# both commits declare, and the two of a bench target the base's manifest does not declare.
RELEASE_NEW_ROWS = [
    "Script Parsing/Script::chunks (1,000 OP_PUSHDATA1 pushes of 100 bytes)",
    "Script Parsing/Script::chunks (1,000 OP_PUSHDATA2 pushes of 100 bytes)",
    "Script Parsing/Script::chunks (1,000 OP_PUSHDATA4 pushes of 100 bytes)",
    "Script Parsing/Script::chunks (1,000 pushes of 32 bytes)",
    "Script Parsing/Script::chunks (10,000 one-byte opcodes)",
    "Script Parsing/Script::truncated_push (1,000 OP_PUSHDATA1 pushes of 100 bytes)",
    "Script Parsing/Script::truncated_push (1,000 OP_PUSHDATA2 pushes of 100 bytes)",
    "Script Parsing/Script::truncated_push (1,000 OP_PUSHDATA4 pushes of 100 bytes)",
    "Script Parsing/Script::truncated_push (1,000 pushes of 32 bytes)",
    "beef_payment/common",
    "beef_payment/large",
]


class ReleaseNewRows(StandInValgrind):
    """The eleven new rows of two release runs, their cells written by the script's own
    `measure` and read by its own `compare`: named new, and the run exits 0."""

    def lister(self, name: str, rows: list[str]) -> Path:
        exe = self.root / name
        listing = "".join(f"printf '%s: benchmark\\n' '{row}'\n" for row in rows)
        exe.write_text(f"#!/bin/sh\n{listing}", encoding="utf-8")
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
        return exe

    def test_the_release_runs_new_rows_are_named_and_the_run_exits_0(self) -> None:
        trees = {"base": self.root / "tree-a", "head": self.root / "tree-b"}
        trees["again"] = trees["base"]
        trees["base"].mkdir()
        trees["head"].mkdir()
        manifest = '[package]\nname = "x"\n\n[[bench]]\nname = "script_bench"\n'
        (trees["base"] / "Cargo.toml").write_text(manifest, encoding="utf-8")
        (trees["head"] / "Cargo.toml").write_text(manifest + '\n[[bench]]\nname = "beef_payment"\n', encoding="utf-8")
        exes = {
            (trees["base"], "script_bench"): self.lister("script_bench-a", [ROW, OTHER]),
            (trees["head"], "script_bench"): self.lister("script_bench-b", [ROW, OTHER, *RELEASE_NEW_ROWS[:9]]),
            (trees["head"], "beef_payment"): self.lister("beef_payment-b", RELEASE_NEW_ROWS[9:]),
        }
        cells = self.root / "cells"
        with (
            mock.patch.object(speed_stage1, "build", side_effect=lambda tree, bench, units, layout, features: exes[(tree, bench)]),
            mock.patch.object(speed_stage1, "build_shim"),
            mock.patch.object(speed_stage1, "version", side_effect=lambda command: f"{command[0]} 1"),
            mock.patch.dict(os.environ, {"PATH": os.environ["PATH"], "BSV_SCRIPT_CORPUS": "/corpus/seed"}, clear=True),
            redirect_stdout(io.StringIO()),
        ):
            for bench in ("script_bench", "beef_payment"):
                for side in speed_stage1.SIDES:
                    argv = ["measure", "--tree", str(trees[side]), "--bench", bench, "--side", side]
                    argv += ["--sha", B if side == "head" else A, "--scratch", str(self.root / "scratch")]
                    argv += ["--output", str(cells / f"{bench}-{side}.json")]
                    self.assertEqual(speed_stage1.main(argv), 0)
        output = self.root / "stage1.json"
        argv = ["compare", "--cells", str(cells), "--base", A, "--head", B]
        argv += ["--benches", '["script_bench", "beef_payment"]', "--output", str(output)]
        out = io.StringIO()
        with redirect_stdout(out):
            code = speed_stage1.main(argv)
        self.assertEqual(code, 0, out.getvalue())
        self.assertNotIn("::error::", out.getvalue())
        for row in RELEASE_NEW_ROWS:
            self.assertIn(f"NEW {row}: read on B alone, so not compared\n", out.getvalue())
        written = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(written["new"], sorted(RELEASE_NEW_ROWS))
        self.assertEqual((written["removed"], written["refused"], written["verdict"]), ([], [], "read"))
        self.assertEqual(sorted(written["rows"]), sorted([ROW, OTHER]))

    def test_a_row_that_moved_to_another_target_is_read_as_the_same_row(self) -> None:
        # A release against the last one: A holds the 1 MiB number rows in `numbers`, B in a
        # target of their own that A's manifest does not declare. The comparison keys a row on
        # its id, whichever bench read it, so each is compared and none is new or removed.
        moved = [f"numbers/{op}/{side}/1048576" for op in ("mul", "sqr", "divrem") for side in ("oracle", "engine")]
        kept = "numbers/mul/engine/65536"
        trees = {"base": self.root / "tree-a", "head": self.root / "tree-b"}
        trees["again"] = trees["base"]
        trees["base"].mkdir()
        trees["head"].mkdir()
        manifest = '[package]\nname = "x"\n\n[[bench]]\nname = "numbers"\n'
        (trees["base"] / "Cargo.toml").write_text(manifest, encoding="utf-8")
        (trees["head"] / "Cargo.toml").write_text(manifest + '\n[[bench]]\nname = "numbers_mib"\n', encoding="utf-8")
        exes = {
            (trees["base"], "numbers"): self.lister("numbers-a", [kept, *moved]),
            (trees["head"], "numbers"): self.lister("numbers-b", [kept]),
            (trees["head"], "numbers_mib"): self.lister("numbers_mib-b", moved),
        }
        cells = self.root / "cells"
        with (
            mock.patch.object(speed_stage1, "build", side_effect=lambda tree, bench, units, layout, features: exes[(tree, bench)]),
            mock.patch.object(speed_stage1, "build_shim"),
            mock.patch.object(speed_stage1, "version", side_effect=lambda command: f"{command[0]} 1"),
            mock.patch.dict(os.environ, {"PATH": os.environ["PATH"], "BSV_SCRIPT_CORPUS": "/corpus/seed"}, clear=True),
            redirect_stdout(io.StringIO()),
        ):
            for bench in ("numbers", "numbers_mib"):
                for side in speed_stage1.SIDES:
                    argv = ["measure", "--tree", str(trees[side]), "--bench", bench, "--side", side]
                    argv += ["--sha", B if side == "head" else A, "--scratch", str(self.root / "scratch")]
                    argv += ["--output", str(cells / f"{bench}-{side}.json")]
                    self.assertEqual(speed_stage1.main(argv), 0)
        self.assertTrue(json.loads((cells / "numbers_mib-base.json").read_text(encoding="utf-8"))["absent"])
        output = self.root / "stage1.json"
        argv = ["compare", "--cells", str(cells), "--base", A, "--head", B]
        argv += ["--benches", '["numbers", "numbers_mib"]', "--output", str(output)]
        out = io.StringIO()
        with redirect_stdout(out):
            code = speed_stage1.main(argv)
        self.assertEqual(code, 0, out.getvalue())
        for word in ("NEW ", "REMOVED ", "::error::"):
            self.assertNotIn(word, out.getvalue())
        written = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual((written["new"], written["removed"], written["refused"], written["verdict"]), ([], [], [], "read"))
        self.assertEqual(sorted(written["rows"]), sorted([kept, *moved]))
        for row in moved:
            self.assertEqual(set(written["rows"][row]["status"].values()), {"same"})
        self.assertIn(f"rows {len(moved) + 1} moved 0 faster 0 slower 0 new 0 removed 0", out.getvalue())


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

    def test_a_row_missing_on_one_read_of_a_side_is_refused(self) -> None:
        # A holds the row and A' does not, or the reverse: a missing cell, never a new row
        result = self.judge(UNCHANGED, UNCHANGED, again_rows={ROW: UNCHANGED[ROW]})
        self.assertEqual(result["verdict"], "refused")
        self.assertIn(f"{OTHER}: not read on A'", result["refused"])
        self.assertEqual((result["new"], result["removed"]), ([], []))
        result = self.judge({ROW: UNCHANGED[ROW]}, UNCHANGED, again_rows=UNCHANGED)
        self.assertIn(f"{OTHER}: not read on A", result["refused"])
        self.assertNotIn(OTHER, result["rows"])
        self.assertEqual((result["new"], result["removed"]), ([], []))
        # A' alone holds it, or A alone: refused, neither new nor removed
        result = self.judge({ROW: UNCHANGED[ROW]}, {ROW: UNCHANGED[ROW]}, again_rows=UNCHANGED)
        self.assertIn(f"{OTHER}: not read on A, B", result["refused"])
        result = self.judge(UNCHANGED, {ROW: UNCHANGED[ROW]}, again_rows={ROW: UNCHANGED[ROW]})
        self.assertIn(f"{OTHER}: not read on B, A'", result["refused"])
        self.assertEqual((result["new"], result["removed"]), ([], []))

    def test_a_row_b_alone_holds_is_new_and_not_refused(self) -> None:
        result = self.judge({ROW: UNCHANGED[ROW]}, UNCHANGED)
        self.assertEqual(result["new"], [OTHER])
        self.assertEqual(result["removed"], [])
        self.assertEqual(result["refused"], [])
        self.assertEqual(result["verdict"], "read")
        self.assertNotIn(OTHER, result["rows"])

    def test_a_row_a_and_a_prime_alone_hold_is_removed_and_not_refused(self) -> None:
        result = self.judge(UNCHANGED, {ROW: UNCHANGED[ROW]})
        self.assertEqual(result["removed"], [OTHER])
        self.assertEqual(result["new"], [])
        self.assertEqual(result["refused"], [])
        self.assertEqual(result["verdict"], "read")

    def test_a_bench_absent_on_one_side_names_its_rows_new(self) -> None:
        absent = cell("base", {}, absent="true")
        result = self.judge({}, UNCHANGED, base_cell=absent, again_cell=cell("again", {}, absent="true"))
        self.assertEqual(result["new"], sorted(UNCHANGED))
        self.assertEqual(result["refused"], [])

    def test_a_row_of_a_bench_whose_cell_is_missing_is_not_named_new(self) -> None:
        # B's cell of the bench read, A's and A' missing: refused for the cells, its rows not new
        result = speed_stage1.compare([cell("head", UNCHANGED)], A, B, ["script_bench"], [])
        self.assertEqual(result["new"], [])
        self.assertEqual(result["verdict"], "refused")
        self.assertIn(f"{ROW}: not read on A, A'", result["refused"])

    def test_new_and_removed_rows_beside_a_moved_row(self) -> None:
        third = "Script Parsing/Script::chunks (10,000 one-byte opcodes)"
        base = {ROW: UNCHANGED[ROW], OTHER: UNCHANGED[OTHER]}
        head = {ROW: PLANTED[ROW], third: counts(9000, 1, 8)}
        result = self.judge(base, head)
        self.assertEqual((result["moved"], result["new"], result["removed"]), ([ROW], [third], [OTHER]))
        self.assertEqual(result["refused"], [])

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

            (cells / "again.json").write_text(json.dumps(cell("again", {ROW: UNCHANGED[ROW]})), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = speed_stage1.main([*args, "--output", str(output)])
            self.assertEqual(code, 1)
            self.assertIn(f"::error::refused: {OTHER}: not read on A'", out.getvalue())

    def run_command(self, base: dict, head: dict, rows: str = "") -> tuple[int, str, dict]:
        with tempfile.TemporaryDirectory() as folder:
            cells = Path(folder) / "cells"
            cells.mkdir()
            for side, found in (("base", base), ("head", head), ("again", base)):
                (cells / f"{side}.json").write_text(json.dumps(cell(side, found)), encoding="utf-8")
            output = Path(folder) / "stage1.json"
            args = ["compare", "--cells", str(cells), "--base", A, "--head", B, "--benches", '["script_bench"]']
            out = io.StringIO()
            with redirect_stdout(out):
                code = speed_stage1.main([*args, "--rows", rows, "--output", str(output)])
            return code, out.getvalue(), json.loads(output.read_text(encoding="utf-8"))

    def test_new_rows_alone_exit_0_and_are_listed(self) -> None:
        code, out, written = self.run_command({ROW: UNCHANGED[ROW]}, UNCHANGED)
        self.assertEqual(code, 0)
        self.assertIn(f"NEW {OTHER}: read on B alone, so not compared", out)
        self.assertNotIn("::error::", out)
        self.assertEqual((written["new"], written["removed"], written["refused"]), ([OTHER], [], []))

    def test_removed_rows_alone_exit_0_and_are_listed(self) -> None:
        code, out, written = self.run_command(UNCHANGED, {ROW: UNCHANGED[ROW]})
        self.assertEqual(code, 0)
        self.assertIn(f"REMOVED {OTHER}: read on A and A' alone, so not compared", out)
        self.assertNotIn("::error::", out)
        self.assertEqual((written["new"], written["removed"], written["refused"]), ([], [OTHER], []))

    def test_new_and_removed_rows_with_a_moved_row_exit_as_the_moved_row_does(self) -> None:
        third = "Script Parsing/Script::chunks (10,000 one-byte opcodes)"
        code, out, written = self.run_command(UNCHANGED, {ROW: PLANTED[ROW], third: counts(9000, 1, 8)})
        self.assertEqual(code, 0)
        self.assertIn(f"MOVED {ROW}: instructions 1873 to 1960, blocks 2 to 3, bytes 50 to 66 (not claimed)", out)
        self.assertIn(f"NEW {third}: read on B alone, so not compared", out)
        self.assertIn(f"REMOVED {OTHER}: read on A and A' alone, so not compared", out)
        self.assertIn("new: 1; removed: 1", out)
        self.assertEqual((written["moved"], written["new"], written["removed"]), ([ROW], [third], [OTHER]))

    def test_a_claimed_new_or_removed_row_is_answered_in_words(self) -> None:
        third = "Script Parsing/Script::chunks (10,000 one-byte opcodes)"
        code, out, written = self.run_command(UNCHANGED, {ROW: UNCHANGED[ROW], third: counts(9000, 1, 8)}, rows=f"{third}; {OTHER}")
        self.assertEqual(code, 0)
        self.assertIn(f"CANNOT COMPARE {third}: the rows input claims it, and it is new, read on B alone", out)
        self.assertIn(f"CANNOT COMPARE {OTHER}: the rows input claims it, and it is removed, read on A and A' alone", out)
        self.assertEqual(written["claimed_one_side"], [third, OTHER])
        self.assertEqual(written["claimed_not_read"], [])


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


# The repository's own map and manifest, which `affected` reads at the head of a recorded diff.
README = (ROOT / "benches" / "README.md").read_text(encoding="utf-8")
CARGO = (ROOT / "Cargo.toml").read_text(encoding="utf-8")

# A change under src/script/ reaches the targets of the map's second, third and fourth rows, less
# the excluded ones, in the manifest's order.
SCRIPT_TARGETS = "script_bench; beef_stream; beef_payment; beef_link; merkle_path; merkle_verify_block; chain_tracker; transaction_sign_verify; wire_codec; sign_paths; script_spend; numbers"

# The targets whose row of the map names paths (`bench_paths`), and what `affected` prints for a
# change it cannot place that touches none of those paths: every other target, by name.
PATH_TARGETS = speed_stage1.bench_paths(README)
EVERY_OTHER_TARGET = "; ".join(t for t in speed_stage1.chosen_benches(CARGO) if t not in PATH_TARGETS)
# What a change under src/primitives/ outside those paths reaches: every target but those, as
# every row of the map names `primitives`.
ALL_TARGETS = "; ".join(speed_stage1.chosen_benches(CARGO))

# The modules of a number engine behind a feature the counts do not turn on, as the tree
# declares its own (`src/primitives/mod.rs`): the engine and a file it declares in turn.
PRIMITIVES_MOD = """pub mod bignum;
pub mod hash;
#[cfg(feature = "a8-sample")]
pub(crate) mod number;
"""
NUMBER_MOD = "mod large;\n\npub fn int() -> u8 {\n    1\n}\n"
NUMBER_LARGE = "pub fn limbs() -> u8 {\n    1\n}\n"
BIGNUM = "pub fn mul() -> u8 {\n    1\n}\n"
HASH = "pub fn sha() -> u8 {\n    1\n}\n"

# The modules of the small tree the diffs are recorded in.
SCRIPT_MOD = """//! The script module.
pub mod chunk;
#[cfg(test)]
#[path = "chunk_tests.rs"]
mod chunk_tests;

pub fn length(bytes: &[u8]) -> usize {
    bytes.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_brace_in_a_string_is_text() {
        assert_eq!(format!("{{}}{}", '}'), "{}}");
        assert_eq!(length(b"ab"), 2);
    }
}
"""
CHUNK = "pub fn first(bytes: &[u8]) -> Option<u8> {\n    bytes.first().copied()\n}\n"
CHUNK_TESTS = "use super::*;\n\n#[test]\nfn first_is_read() {\n    assert_eq!(first(b\"a\"), Some(b'a'));\n}\n"
SCRIPT_BENCH = '#[path = "../tests/support/script_seed.rs"]\nmod seed;\n\nfn main() {}\n'
NUMBERS_BENCH = '#[path = "support/number_operands.rs"]\nmod number_operands;\n\nfn main() {}\n'
WALLET = "pub fn name() -> &'static str {\n    \"wallet\"\n}\n"
AUTH = "pub fn peer() -> u8 {\n    1\n}\n"


class RecordedDiffs(unittest.TestCase):
    """A small repository of the test's own, holding this repository's map and manifest, in which
    a diff is recorded and `affected` run on it."""

    def setUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.repo = Path(self.dir.name)
        self.env = mock.patch.dict(
            os.environ,
            {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
             "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"},
        )
        self.env.start()
        self.git("init", "-q", "-b", "main")
        self.write({
            "Cargo.toml": CARGO,
            "README.md": "# a tree\n",
            "benches/README.md": README,
            "src/lib.rs": "pub mod auth;\npub mod script;\npub mod wallet;\n",
            "src/script/mod.rs": SCRIPT_MOD,
            "src/script/chunk.rs": CHUNK,
            "src/script/chunk_tests.rs": CHUNK_TESTS,
            "src/script/CLAUDE.md": "# Script\n",
            "src/wallet/mod.rs": WALLET,
            "src/auth/mod.rs": AUTH,
            "tests/a_test.rs": "#[test]\nfn t() {}\n",
            "benches/CLAUDE.md": "# Benches\n",
            "benches/baseline.json": "{}\n",
            "benches/script_bench.rs": SCRIPT_BENCH,
            "benches/numbers.rs": NUMBERS_BENCH,
            "benches/numbers_mib.rs": NUMBERS_BENCH,
            "benches/numbers_large.rs": NUMBERS_BENCH,
            "benches/support/number_operands.rs": "pub fn operands() -> u8 {\n    1\n}\n",
            "tests/support/script_seed.rs": "pub fn seed() -> u8 {\n    1\n}\n",
        })
        self.base = self.commit()

    def tearDown(self) -> None:
        self.env.stop()
        self.dir.cleanup()

    def git(self, *args: str) -> str:
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True, stdout=subprocess.PIPE, text=True).stdout

    def write(self, files: dict[str, str]) -> None:
        for name, text in files.items():
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")

    def commit(self) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "--no-gpg-sign", "--allow-empty", "-m", "a change")
        return self.git("rev-parse", "HEAD").strip()

    def change(self, files: dict[str, str]) -> str:
        self.write(files)
        head = self.commit()
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(speed_stage1.main(["affected", "--repo", str(self.repo), self.base, head]), 0)
        return out.getvalue().strip()

    def from_base(self, files: dict[str, str]) -> str:
        self.git("reset", "-q", "--hard", self.base)
        return self.change(files)


class Affected(RecordedDiffs):
    """`affected` on diffs recorded in that repository."""

    def test_a_change_under_src_script_reaches_the_rows_that_name_script(self) -> None:
        got = self.change({"src/script/chunk.rs": CHUNK.replace(".first()", ".iter().next()")})
        self.assertEqual(got, SCRIPT_TARGETS)
        for excluded in ("numbers_large", "beef_stream_memory", "wallet_http"):
            self.assertNotIn(excluded, got.split("; "))

    def test_a_change_under_src_wallet_reaches_wire_codec_and_sign_paths(self) -> None:
        self.assertEqual(self.change({"src/wallet/mod.rs": WALLET.replace('"wallet"', '"a wallet"')}), "wire_codec; sign_paths")

    def test_a_document_alone_reaches_none(self) -> None:
        self.assertEqual(self.change({"README.md": "# another tree\n", "src/script/CLAUDE.md": "# Scripts\n"}), "none")

    def test_a_test_file_alone_reaches_none(self) -> None:
        got = self.change({
            "tests/a_test.rs": "#[test]\nfn u() {}\n",
            "src/script/chunk_tests.rs": CHUNK_TESTS.replace("first_is_read", "the_first_byte_is_read"),
        })
        self.assertEqual(got, "none")

    def test_a_subtree_the_map_names_nowhere_reaches_every_target(self) -> None:
        # Unknown is not unreached: a subtree the section does not mention at all. Every target
        # but the ones whose row names paths, which a change to those paths alone reaches.
        self.assertEqual(self.change({"src/fresh/mod.rs": "pub fn x() -> u8 {\n    1\n}\n"}), EVERY_OTHER_TARGET)
        # `src/lib.rs` stands under every module, as the section says.
        self.assertEqual(self.change({"src/lib.rs": "pub mod auth;\npub mod script;\npub mod wallet;\npub mod util;\n"}), EVERY_OTHER_TARGET)

    def test_a_change_inside_modules_the_map_says_no_target_reaches_counts_none(self) -> None:
        self.assertEqual(self.change({"src/auth/mod.rs": AUTH.replace("1", "2")}), "none")
        self.assertEqual(self.change({"src/kvstore/mod.rs": "pub fn k() -> u8 {\n    1\n}\n", "src/send_rule/mod.rs": "pub fn s() {}\n"}), "none")

    def test_an_unreached_and_a_measured_module_reach_the_measured_one_s_targets(self) -> None:
        got = self.change({"src/auth/mod.rs": AUTH.replace("1", "3"), "src/wallet/mod.rs": WALLET.replace('"wallet"', '"a wallet"')})
        self.assertEqual(got, "wire_codec; sign_paths")

    def test_the_unreached_modules_are_read_from_the_map_s_own_sentence(self) -> None:
        unreached = speed_stage1.unreached_modules(README)
        for module in ("auth", "messages", "overlay", "storage", "registry", "kvstore", "identity", "compat", "totp", "public_address", "send_rule"):
            self.assertIn(module, unreached)
        # No module a row names, and none the section stands under every module, is read as unreached.
        for module in ("primitives", "script", "transaction", "wallet", "block", "util", "error", "lib", "outward_client"):
            self.assertNotIn(module, unreached)
        # A map without the sentence says no module is unreached, so every unnamed subtree reaches every target.
        self.assertEqual(speed_stage1.unreached_modules(README.replace(speed_stage1.UNREACHED_OPENING, "Some modules: ", 1)), set())

    def test_a_comment_or_an_inline_test_module_alone_reaches_none(self) -> None:
        text = SCRIPT_MOD.replace("//! The script module.", "//! The script module, its parts.")
        text = text.replace("pub fn length", "// the length of a script\npub fn length")
        text = text.replace('assert_eq!(length(b"ab"), 2);', 'assert_eq!(length(b"abc"), 3);')
        self.assertEqual(self.change({"src/script/mod.rs": text}), "none")

    def test_code_beside_a_test_module_reaches_the_targets(self) -> None:
        text = SCRIPT_MOD.replace("bytes.len()\n}", "bytes.len()\n}\n\npub fn empty(bytes: &[u8]) -> bool {\n    bytes.is_empty()\n}")
        self.assertEqual(self.change({"src/script/mod.rs": text}), SCRIPT_TARGETS)

    def test_a_file_a_test_declaration_names_stops_being_one_when_declared_plainly(self) -> None:
        text = SCRIPT_MOD.replace('#[cfg(test)]\n#[path = "chunk_tests.rs"]\nmod chunk_tests;', '#[path = "chunk_tests.rs"]\npub mod chunk_tests;')
        self.assertEqual(self.change({"src/script/mod.rs": text}), SCRIPT_TARGETS)
        head = self.git("rev-parse", "HEAD").strip()
        self.assertIn("src/script/chunk_tests.rs", speed_stage1.uncounted_files(speed_stage1.tree_files(self.repo, self.base)))
        self.assertNotIn("src/script/chunk_tests.rs", speed_stage1.uncounted_files(speed_stage1.tree_files(self.repo, head)))

    def test_an_input_of_every_build_reaches_every_target(self) -> None:
        for name, text in (
            ("Cargo.toml", CARGO + "\n# a comment\n"),
            ("Cargo.lock", "version = 4\n"),
            ("build.rs", "fn main() {}\n"),
            ("rust-toolchain.toml", '[toolchain]\nchannel = "1.100.1"\n'),
            (".cargo/config.toml", "[build]\n"),
            (".cargo/config", "[build]\n"),
        ):
            with self.subTest(name=name):
                self.assertEqual(self.from_base({name: text}), EVERY_OTHER_TARGET)

    def test_a_file_under_cargo_that_cargo_does_not_read_reaches_none(self) -> None:
        # The equivalent-mutants record: read by cargo-mutants and `mutants_entries.py`, never by a build.
        for name, text in (
            (".cargo/mutants.d/script-chunk.toml", "exclude_re = []\n"),
            (".cargo/mutants.toml", "timeout_multiplier = 2.0\n"),
        ):
            with self.subTest(name=name):
                self.assertEqual(self.from_base({name: text}), "none")

    def test_a_bench_source_reaches_the_targets_that_read_it(self) -> None:
        for files, want in (
            ({"benches/script_bench.rs": SCRIPT_BENCH + "// more\n"}, "script_bench"),
            ({"benches/support/number_operands.rs": "pub fn operands() -> u8 {\n    2\n}\n"}, "numbers; numbers_mib"),
            ({"benches/numbers.rs": NUMBERS_BENCH + "// more\n"}, "numbers"),
            ({"benches/numbers_mib.rs": NUMBERS_BENCH + "// more\n"}, "numbers_mib"),
            ({"tests/support/script_seed.rs": "pub fn seed() -> u8 {\n    2\n}\n"}, "script_bench"),
            ({"benches/numbers_large.rs": NUMBERS_BENCH + "// more\n"}, "none"),
            ({"benches/support/unread.rs": "pub fn x() {}\n"}, EVERY_OTHER_TARGET),
            ({"benches/baseline.json": "{\"a\": 1}\n", "benches/CLAUDE.md": "# The benches\n"}, "none"),
            (
                {"benches/script_bench.rs": SCRIPT_BENCH + "// more\n", "src/wallet/mod.rs": WALLET.replace('"wallet"', '"a wallet"')},
                "script_bench; wire_codec; sign_paths",
            ),
        ):
            with self.subTest(files=sorted(files)):
                self.assertEqual(self.from_base(files), want)

    def test_a_file_a_bench_reads_when_it_runs_reaches_that_bench(self) -> None:
        self.write({"tests/fixtures/wire/abortAction.json": '{"cases": []}\n', "tests/fixtures/other/x.json": "{}\n"})
        self.base = self.commit()
        self.assertEqual(self.from_base({"tests/fixtures/wire/abortAction.json": '{"cases": [1]}\n'}), "wire_codec")
        self.assertEqual(self.from_base({"tests/fixtures/wire/getHeight.json": "{}\n"}), "wire_codec")
        self.assertEqual(self.from_base({"tests/fixtures/other/x.json": '{"a": 1}\n'}), "none")
        self.assertEqual(self.from_base({"tests/fixtures/wire.json": "{}\n"}), "none")

    def test_a_read_the_base_listed_and_the_head_dropped_still_reaches(self) -> None:
        self.write({"tests/fixtures/wire/abortAction.json": '{"cases": []}\n'})
        self.base = self.commit()
        readme = README.replace(" | `tests/fixtures/wire/` |", " | |", 1)
        self.assertNotEqual(readme, README)
        got = self.from_base({"benches/README.md": readme, "tests/fixtures/wire/abortAction.json": '{"cases": [1]}\n'})
        self.assertEqual(got, "wire_codec")

    def test_a_file_declared_plainly_and_by_a_test_oracle_is_measured(self) -> None:
        # the tree's shape: `src/primitives/bignum.rs` is declared by its `mod.rs` and again, by
        # `#[path]`, by a `#[cfg(test)]` oracle
        mod = SCRIPT_MOD.replace("pub mod chunk;\n", 'pub mod chunk;\npub mod num;\n#[cfg(test)]\n#[path = "num_oracle.rs"]\nmod num_oracle;\n')
        self.write({
            "src/script/mod.rs": mod,
            "src/script/num.rs": "pub fn n() -> u8 {\n    1\n}\n",
            "src/script/num_oracle.rs": '#[path = "num.rs"]\nmod num;\n',
        })
        self.base = self.commit()
        self.assertEqual(self.change({"src/script/num.rs": "pub fn n() -> u8 {\n    2\n}\n"}), SCRIPT_TARGETS)

    def test_adding_or_removing_a_cfg_test_line_is_measured(self) -> None:
        text = SCRIPT_MOD.replace("#[cfg(test)]\nmod tests {", "mod tests {")
        self.assertEqual(self.change({"src/script/mod.rs": text}), SCRIPT_TARGETS)

    def test_a_file_holding_an_inner_cfg_test_is_test_code(self) -> None:
        self.write({
            "src/script/mod.rs": SCRIPT_MOD.replace("pub mod chunk;\n", "pub mod chunk;\npub mod inner;\n"),
            "src/script/inner.rs": "#![cfg(test)]\n\nfn a() -> u8 {\n    1\n}\n",
        })
        self.base = self.commit()
        self.assertEqual(self.change({"src/script/inner.rs": "#![cfg(test)]\n\nfn a() -> u8 {\n    2\n}\n"}), "none")

    def test_a_file_a_test_file_declares_is_test_code(self) -> None:
        self.write({
            "src/script/chunk_tests.rs": "mod helper;\n" + CHUNK_TESTS,
            "src/script/chunk_tests/helper.rs": "pub fn h() -> u8 {\n    1\n}\n",
        })
        self.base = self.commit()
        self.assertEqual(self.change({"src/script/chunk_tests/helper.rs": "pub fn h() -> u8 {\n    2\n}\n"}), "none")

    def test_a_test_module_a_path_attribute_names_is_test_code(self) -> None:
        self.write({
            "src/script/mod.rs": SCRIPT_MOD.replace("pub mod chunk;\n", 'pub mod chunk;\n#[cfg(test)]\n#[path = "other/x_tests.rs"]\nmod x_tests;\n'),
            "src/script/other/x_tests.rs": "#[test]\nfn x() {}\n",
        })
        self.base = self.commit()
        self.assertEqual(self.change({"src/script/other/x_tests.rs": "#[test]\nfn y() {}\n"}), "none")

    def test_braces_in_comments_and_raw_strings_inside_a_test_module_are_text(self) -> None:
        def text(value: str) -> str:
            return SCRIPT_MOD.replace(
                "    use super::*;\n",
                '    use super::*;\n    // }\n    /* } */\n    const RAW: &str = r##"a"}"##;\n    const VALUE: u8 = ' + value + ";\n",
            )

        self.write({"src/script/mod.rs": text("1")})
        self.base = self.commit()
        self.assertEqual(self.change({"src/script/mod.rs": text("2")}), "none")

    def test_a_file_that_is_not_rust_is_measured(self) -> None:
        self.assertEqual(self.change({"src/script/words.txt": "one\ntwo\n"}), SCRIPT_TARGETS)

    def test_a_mode_change_of_a_measured_file_is_measured(self) -> None:
        path = self.repo / "src" / "script" / "chunk.rs"
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        self.git("add", "--chmod=+x", "src/script/chunk.rs")
        self.git("commit", "-q", "--no-gpg-sign", "-m", "a mode")
        head = self.git("rev-parse", "HEAD").strip()
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(speed_stage1.main(["affected", "--repo", str(self.repo), self.base, head]), 0)
        self.assertEqual(out.getvalue().strip(), SCRIPT_TARGETS)


class CompiledOut(RecordedDiffs):
    """A change the counts' build compiles out reaches no target: a file every `mod` declaration
    of which stands under a `cfg` that build makes false (`#[cfg(test)]`, a feature the counts do
    not turn on), followed from the declarations and read from no list. The test that names the
    tree's own number engine fails the day the engine or its oracle moves out of the counts'
    reading."""

    # The tree's number engine, which every build compiles since #514's switch, and the first
    # engine, the unit tests' oracle alone.
    COMPILED = (
        "src/primitives/number/mod.rs",
        "src/primitives/number/large.rs",
        "src/primitives/bignum_engine_int.rs",
        "src/script/spend/num_int.rs",
        "src/primitives/bignum.rs",
        "src/primitives/bignum_arith.rs",
        "src/script/script_num.rs",
        "src/script/spend/num.rs",
    )
    ORACLE = (
        "src/primitives/bignum_engine.rs",
        "src/primitives/bignum_oracle.rs",
    )

    def gate(self) -> None:
        self.write({
            "src/lib.rs": "pub mod auth;\npub mod primitives;\npub mod script;\npub mod wallet;\n",
            "src/primitives/mod.rs": PRIMITIVES_MOD,
            "src/primitives/bignum.rs": BIGNUM,
            "src/primitives/hash.rs": HASH,
            "src/primitives/number/mod.rs": NUMBER_MOD,
            "src/primitives/number/large.rs": NUMBER_LARGE,
        })
        self.base = self.commit()

    def tree(self) -> dict[str, str]:
        return {
            str(path.relative_to(ROOT)): path.read_text(encoding="utf-8", errors="replace")
            for path in sorted((ROOT / "src").rglob("*.rs"))
        }

    def test_a_cfg_predicate_is_read_as_the_counts_build_reads_it(self) -> None:
        on = frozenset({"wallet", "script"})
        for predicate, want in (
            ("test", False),
            ('feature = "wallet"', True),
            ('feature = "a8-sample"', False),
            ('not(feature = "a8-sample")', True),
            ('all(test, feature = "wallet")', False),
            ('all(feature = "wallet", feature = "script")', True),
            ('all(feature = "a8-sample", feature = "internal-test-doors")', False),
            ('any(test, feature = "internal-test-doors")', False),
            ('any(feature = "http", feature = "wallet")', True),
            # One true part decides an `any` whatever the others are, as one false part an `all`.
            ('any(feature = "wallet", target_arch = "wasm32")', True),
            ('not(any(feature = "wallet", target_arch = "wasm32"))', False),
            # What this cannot decide is unknown, and an unknown `cfg` reads as compiled.
            ('target_arch = "wasm32"', None),
            ('any(test, target_arch = "wasm32")', None),
            ('all(feature = "wallet", not(target_arch = "wasm32"))', None),
            ('all(test, target_arch = "wasm32")', False),
            ("debug_assertions", None),
            ('all(feature = "wallet"', None),
            ("", None),
            # A text that is no predicate: a `not` of two parts, a value that is no string, a
            # character no token holds, text after the predicate.
            ('not(test, feature = "wallet")', None),
            ("feature = wallet", None),
            ('all(test; feature = "wallet")', None),
            ('test, feature = "wallet"', None),
        ):
            with self.subTest(predicate=predicate):
                self.assertIs(speed_stage1.cfg_holds(predicate, on), want)
        # With no manifest to read, no feature is known on or off; `test` still is.
        self.assertIsNone(speed_stage1.cfg_holds('feature = "wallet"', None))
        self.assertIs(speed_stage1.cfg_holds("test", None), False)
        self.assertTrue(speed_stage1.compiled_out('    #[cfg(feature = "a8-sample")]', on))
        self.assertFalse(speed_stage1.compiled_out('#[cfg(feature = "wallet")]', on))
        self.assertFalse(speed_stage1.compiled_out('#[cfg_attr(not(test), allow(dead_code))]', on))
        # A `cfg_attr` is no `cfg`, with attributes after its predicate or with none.
        self.assertFalse(speed_stage1.compiled_out("#[cfg_attr(test)]", on))

    def test_the_counts_features_are_read_from_the_manifest(self) -> None:
        manifest = '[features]\ndefault = ["primitives", "script"]\nprimitives = []\nscript = ["primitives"]\n'
        manifest += 'wallet = ["transaction", "dep:url", "serde/derive"]\ntransaction = ["script"]\nother = ["wallet"]\n'
        self.assertEqual(speed_stage1.counted_features(manifest), frozenset({"wallet", "default", "transaction", "script", "primitives"}))
        self.assertIsNone(speed_stage1.counted_features(None))
        self.assertIsNone(speed_stage1.counted_features("[features"))

    def test_a_change_wholly_inside_a_module_the_counts_compile_out_reaches_none(self) -> None:
        self.gate()
        got = self.change({
            "src/primitives/number/mod.rs": NUMBER_MOD.replace("1", "2"),
            "src/primitives/number/large.rs": NUMBER_LARGE.replace("1", "2"),
        })
        self.assertEqual(got, "none")

    def test_a_compiled_out_file_beside_a_compiled_one_maps_as_the_compiled_one(self) -> None:
        self.gate()
        got = self.change({
            "src/primitives/number/large.rs": NUMBER_LARGE.replace("1", "3"),
            "src/wallet/mod.rs": WALLET.replace('"wallet"', '"a wallet"'),
        })
        self.assertEqual(got, "wire_codec; sign_paths")
        self.assertEqual(self.from_base({"src/wallet/mod.rs": WALLET.replace('"wallet"', '"a wallet"')}), "wire_codec; sign_paths")

    def test_a_module_that_stops_being_gated_reaches_its_targets(self) -> None:
        self.gate()
        # The gate lifted: the declaration's line is itself a measured change, and from the next
        # commit on the engine's files map as their paths do.
        lifted = PRIMITIVES_MOD.replace('#[cfg(feature = "a8-sample")]\n', "")
        self.assertNotEqual(lifted, PRIMITIVES_MOD)
        self.assertEqual(self.change({"src/primitives/mod.rs": lifted}), EVERY_OTHER_TARGET)
        self.base = self.git("rev-parse", "HEAD").strip()
        self.assertEqual(self.change({"src/primitives/number/large.rs": NUMBER_LARGE.replace("1", "4")}), ALL_TARGETS)

    def test_a_feature_the_counts_gain_ends_the_exclusion(self) -> None:
        self.gate()
        with mock.patch.object(speed_stage1, "FEATURES", "wallet,a8-sample"):
            self.assertEqual(self.change({"src/primitives/number/large.rs": NUMBER_LARGE.replace("1", "5")}), ALL_TARGETS)
        # And so does the manifest's own word: a feature the counts turn on that names it.
        gained = speed_stage1.counted_features(CARGO.replace('\nscript = ["primitives"]\n', '\nscript = ["primitives", "a8-sample"]\n', 1))
        assert gained is not None
        self.assertIn("a8-sample", gained)

    def test_the_tree_s_number_engine_is_counted_and_its_oracle_is_not(self) -> None:
        # The engine is every build's since #514's switch, so a change to it is counted on every
        # target its subtree reaches; the first engine is built in the unit tests alone.
        features = speed_stage1.counted_features(CARGO)
        assert features is not None
        out = speed_stage1.uncounted_files(self.tree(), features)
        for path in self.COMPILED:
            with self.subTest(path=path):
                self.assertNotIn(path, out)
        for path in self.ORACLE:
            with self.subTest(path=path):
                self.assertIn(path, out)

    def test_the_counts_features_are_wallet_s(self) -> None:
        # Fails the day the counts' feature set changes (the script's `FEATURES`, or the
        # manifest's `default` or a feature those name).
        features = speed_stage1.counted_features(CARGO)
        assert features is not None
        self.assertEqual(speed_stage1.FEATURES, "wallet")
        self.assertLessEqual({"wallet", "transaction", "script", "block", "primitives", "default"}, features)
        for off in ("http", "auth", "internal-test-doors", "a8-read-in-place"):
            self.assertNotIn(off, features)

    def test_a_file_holding_an_inner_cfg_of_a_feature_the_counts_leave_off_is_compiled_out(self) -> None:
        on = frozenset({"wallet"})
        files = {
            "src/lib.rs": "pub mod engine;\npub mod wasm;\n",
            "src/engine.rs": '#![cfg(feature = "a8-sample")]\n\npub fn f() -> u8 {\n    1\n}\n',
            "src/wasm.rs": '#![cfg(target_arch = "wasm32")]\n\npub fn g() -> u8 {\n    1\n}\n',
        }
        # Out though `src/lib.rs` declares it plainly; the `cfg` this cannot decide is compiled.
        self.assertEqual(speed_stage1.uncounted_files(files, on), {"src/engine.rs"})
        # With the feature on the file is compiled, and with no manifest read no feature is off.
        self.assertEqual(speed_stage1.uncounted_files(files, on | {"a8-sample"}), set())
        self.assertEqual(speed_stage1.uncounted_files(files, None), set())

    def test_each_commit_s_code_is_read_by_its_own_manifest_s_features(self) -> None:
        # The features the counts turn on are read at each commit: where a change turns the
        # engine's feature on by default, or off again, each side's lines are read as that side
        # builds them, so code either side compiles is measured.
        gained = CARGO.replace('default = ["primitives", "script"]', 'default = ["primitives", "script", "a8-sample"]', 1)
        self.assertNotEqual(gained, CARGO)

        def room(operand: str) -> str:
            text = "pub fn peak(lens: &[usize]) -> usize {\n    let peak = lens.len();\n"
            text += '    #[cfg(feature = "a8-sample")]\n    let peak = peak.saturating_add(tables(' + operand + "));\n"
            return text + "    peak.max(2)\n}\n"

        def head() -> str:
            return self.git("rev-parse", "HEAD").strip()

        self.gate()
        self.write({"src/script/room.rs": room("lens"), "src/script/mod.rs": SCRIPT_MOD.replace("pub mod chunk;\n", "pub mod chunk;\npub mod room;\n")})
        off = self.base = self.commit()
        edit = {"src/primitives/number/large.rs": NUMBER_LARGE.replace("1", "6"), "src/script/room.rs": room("operands")}
        both = ["src/primitives/number/large.rs", "src/script/room.rs"]
        # Off on both sides: a gated file and a gated statement, no measured path.
        self.assertEqual(self.from_base(edit), "none")
        self.assertEqual(speed_stage1.measured_paths(self.repo, off, head()), [])
        # On at the head alone: the lines the head adds are compiled there.
        self.assertEqual(self.from_base({"Cargo.toml": gained, **edit}), "every target")
        self.assertEqual(speed_stage1.measured_paths(self.repo, off, head()), both)
        # On at the base alone: the lines the head removes were compiled there.
        self.assertEqual(self.from_base({"Cargo.toml": gained}), EVERY_OTHER_TARGET)
        on = self.base = head()
        self.assertEqual(self.change({"Cargo.toml": CARGO, **edit}), "every target")
        self.assertEqual(speed_stage1.measured_paths(self.repo, on, head()), both)

    def test_the_lines_of_an_item_under_a_false_cfg_are_found_or_read_as_compiled(self) -> None:
        on = frozenset({"wallet"})
        gate = '#[cfg(feature = "a8-sample")]\n'
        for name, text, want in (
            # the statement of the tree's own `arithmetic_room.rs`
            ("a let", "fn f() {\n    let peak = 1;\n    " + gate + "    let peak = peak.saturating_add(g(opcode, operands));\n    if peak > 2 {\n    }\n}\n", {4}),
            ("a let of a struct", gate + "let x = Foo { a: 1 };\nlet y = 2;\n", {2}),
            # a statement ends at its `;` whatever blocks it holds (`ENDS_AT_SEMICOLON`), and the
            # one after it stays compiled: by each keyword, after a `pub` and after indentation
            ("a let of two blocks", gate + "let x = if c {\n    1\n} else {\n    2\n};\nlet y = 3;\n", {2, 3, 4, 5, 6}),
            ("an indented let of two blocks", "fn f() {\n    " + gate + "    let x = if c {\n        1\n    } else {\n        2\n    };\n    let y = 3;\n}\n", {3, 4, 5, 6, 7}),
            ("an attribute before a let of two blocks", gate + "#[allow(unused)]\nlet x = if c {\n    1\n} else {\n    2\n};\nlet y = 3;\n", {2, 3, 4, 5, 6, 7}),
            ("a public constant of two blocks", gate + "pub const X: u8 = if A {\n    1\n} else {\n    2\n};\nfn real() {}\n", {2, 3, 4, 5, 6}),
            ("a scoped static of two blocks", gate + "pub(crate) static X: u8 = if A {\n    1\n} else {\n    2\n};\nfn real() {}\n", {2, 3, 4, 5, 6}),
            ("a type alias over a block", gate + "type X = dyn Fn(u8) -> Foo<{ N }>\n    + Send;\ntype Y = u8;\n", {2, 3}),
            ("a use that ends on the next line", gate + "use a::{b, c}\n    ;\nuse d;\n", {2, 3}),
            ("a let of an array", gate + "let x = [1, 2];\nlet y = 3;\n", {2}),
            ("a function", gate + "fn helper() {\n    1;\n}\nfn real() {}\n", {2, 3, 4}),
            ("a const function", gate + "pub(crate) const fn helper() -> u8 {\n    1\n}\nfn real() {}\n", {2, 3, 4}),
            ("a const unsafe function", gate + "const unsafe fn helper() -> u8 {\n    1\n}\nfn real() {}\n", {2, 3, 4}),
            ("a const async function", gate + "const async fn helper() -> u8 {\n    1\n}\nfn real() {}\n", {2, 3, 4}),
            ("a const extern function", gate + 'const extern "C" fn helper() -> u8 {\n    1\n}\nfn real() {}\n', {2, 3, 4}),
            ("a constant", gate + "const X: Foo = Foo {\n    a: 1,\n};\nfn real() {}\n", {2, 3, 4}),
            ("an impl", gate + "impl Foo for Bar {\n    fn a(&self) -> u8 { 1 }\n}\nfn f() {}\n", {2, 3, 4}),
            ("a use", gate + "use a::{b, c};\nuse d;\n", {2}),
            ("a module", "#[cfg(test)]\n#[allow(x)]\nmod tests {\n    use super::*;\n}\nfn f() {}\n", {2, 3, 4, 5}),
            ("a declaration", '#[cfg(test)]\n#[path = "x.rs"]\nmod x;\nfn f() {}\n', {2, 3}),
            ("a match arm's block", "match x {\n    " + gate + "    A => {\n        1\n    }\n    B => 2,\n}\n", {3, 4, 5}),
            ("a comment between", gate + "// why; here, }\nfn helper() {\n}\nfn real() {}\n", {2, 3, 4}),
            ("a brace in a string", gate + 'fn helper() {\n    a("}");\n    b();\n}\nfn real() {}\n', {2, 3, 4, 5}),
            ("a brace in a char", gate + "fn helper() {\n    a('}');\n    b();\n}\nfn real() {}\n", {2, 3, 4, 5}),
            # an item whose end the scan cannot tell holds no line: its lines read as compiled
            ("a field", "struct S {\n    " + gate + "    a: u8,\n    b: u8,\n}\n", set()),
            ("the last field", "struct S {\n    b: u8,\n    " + gate + "    a: u8\n}\nfn f() { g(); }\n", set()),
            ("a match arm's expression", "match x {\n    " + gate + "    A => 1,\n    B => 2,\n}\n", set()),
            ("a match arm's expression before a block arm", "match x {\n    " + gate + "    A => 1,\n    B => {\n        2\n    }\n}\n", set()),
            ("a parameter", "fn f(\n    " + gate + "    a: u8,\n    b: u8,\n) {}\n", set()),
            ("a variant", "enum E {\n    " + gate + "    A(u8, u8),\n    B,\n}\n", set()),
            ("a block's last expression", "fn f() -> u8 {\n    " + gate + "    g()\n}\nfn h() { a; }\n", set()),
            ("a let of two generic arguments", gate + "let x: Result<A, B> = f();\nlet y = 2;\n", set()),
            ("no end", gate + "fn helper() {\n", set()),
            ("no item", "fn real() {}\n" + gate, set()),
            # a `cfg` that shares its line with its item is not read: the item under it is another
            ("an item on the cfg's own line", "#[cfg(test)] fn helper() {}\nfn real() {\n    1;\n}\n", set()),
            # a `cfg` the counts' build makes true, and one it cannot decide
            ("a feature that is on", '#[cfg(feature = "wallet")]\nfn f() {}\n', set()),
            ("a target", '#[cfg(target_arch = "wasm32")]\nfn f() {}\n', set()),
        ):
            with self.subTest(name=name):
                self.assertEqual(speed_stage1.uncounted_lines(text, on), want)

    def test_a_statement_under_a_false_cfg_alone_reaches_none(self) -> None:
        def room(operand: str, floor: str = "2") -> str:
            text = "pub fn peak(lens: &[usize]) -> usize {\n    let peak = lens.len();\n"
            text += '    #[cfg(feature = "a8-sample")]\n    let peak = peak.saturating_add(tables(' + operand + "));\n"
            return text + "    peak.max(" + floor + ")\n}\n"

        self.write({"src/script/room.rs": room("lens"), "src/script/mod.rs": SCRIPT_MOD.replace("pub mod chunk;\n", "pub mod chunk;\npub mod room;\n")})
        self.base = self.commit()
        self.assertEqual(self.from_base({"src/script/room.rs": room("operands")}), "none")
        # The line beside it is compiled, and so is the statement once the `cfg` line is gone.
        self.assertEqual(self.from_base({"src/script/room.rs": room("operands", "3")}), SCRIPT_TARGETS)
        self.assertEqual(self.from_base({"src/script/room.rs": room("lens").replace('    #[cfg(feature = "a8-sample")]\n', "")}), SCRIPT_TARGETS)
        with mock.patch.object(speed_stage1, "FEATURES", "wallet,a8-sample"):
            self.assertEqual(self.from_base({"src/script/room.rs": room("operands")}), SCRIPT_TARGETS)

    def test_an_inline_module_the_counts_compile_out_alone_reaches_none(self) -> None:
        gated = SCRIPT_MOD + '\n#[cfg(feature = "a8-sample")]\nmod doors {\n    pub fn door() -> u8 {\n        1\n    }\n}\n'
        self.write({"src/script/mod.rs": gated})
        self.base = self.commit()
        self.assertEqual(self.change({"src/script/mod.rs": gated.replace("        1\n    }\n}\n", "        2\n    }\n}\n")}), "none")
        with mock.patch.object(speed_stage1, "FEATURES", "wallet,a8-sample"):
            self.assertEqual(self.from_base({"src/script/mod.rs": gated.replace("        1\n    }\n}\n", "        3\n    }\n}\n")}), SCRIPT_TARGETS)


class PathTargets(RecordedDiffs):
    """A target whose row of the map names paths (`numbers_mib`, the six 1 MiB number rows) is
    counted for a change to those paths or to its own sources, and for no other change."""

    def setUp(self) -> None:
        super().setUp()
        self.write({
            "src/lib.rs": "pub mod auth;\npub mod primitives;\npub mod script;\npub mod wallet;\n",
            "src/primitives/mod.rs": PRIMITIVES_MOD.replace('#[cfg(feature = "a8-sample")]\n', ""),
            "src/primitives/bignum.rs": BIGNUM,
            "src/primitives/hash.rs": HASH,
            "src/primitives/number/mod.rs": NUMBER_MOD,
            "src/primitives/number/large.rs": NUMBER_LARGE,
        })
        self.base = self.commit()

    def test_the_row_s_paths_are_read_from_the_map(self) -> None:
        self.assertEqual(PATH_TARGETS, {"numbers_mib": ["src/primitives/bignum*.rs", "src/primitives/number/"]})
        self.assertEqual(speed_stage1.bench_map(README)["numbers_mib"], ["primitives"])
        self.assertNotIn("numbers", PATH_TARGETS)
        self.assertTrue(speed_stage1.path_reaches("src/primitives/bignum*.rs", "src/primitives/bignum_engine.rs"))
        self.assertTrue(speed_stage1.path_reaches("src/primitives/number/", "src/primitives/number/large/ntt.rs"))
        self.assertFalse(speed_stage1.path_reaches("src/primitives/bignum*.rs", "src/primitives/hash.rs"))
        self.assertFalse(speed_stage1.path_reaches("src/primitives/number/", "src/primitives/number.rs"))
        # A row that names a subtree beside a path is no such row: its subtree reaches it.
        mixed = README.replace("| `src/primitives/bignum*.rs`, `src/primitives/number/` |", "| `primitives`, `src/primitives/number/` |", 1)
        self.assertEqual(speed_stage1.bench_paths(mixed), {})

    def test_a_change_to_the_number_engine_s_files_counts_the_target(self) -> None:
        self.assertEqual(self.from_base({"src/primitives/bignum.rs": BIGNUM.replace("1", "2")}), ALL_TARGETS)
        self.assertEqual(self.from_base({"src/primitives/number/large.rs": NUMBER_LARGE.replace("1", "2")}), ALL_TARGETS)

    def test_no_other_change_counts_the_target(self) -> None:
        for files in (
            {"src/primitives/hash.rs": HASH.replace("1", "2")},
            {"src/script/chunk.rs": CHUNK.replace(".first()", ".iter().next()")},
            {"benches/numbers.rs": NUMBERS_BENCH + "// more\n"},
            {"Cargo.toml": CARGO + "\n# a comment\n"},
            {"src/lib.rs": "pub mod auth;\npub mod primitives;\npub mod script;\npub mod wallet;\npub mod util;\n"},
            # a comment alone in the engine's own file is no measured change
            {"src/primitives/bignum.rs": "// the product\n" + BIGNUM},
        ):
            with self.subTest(files=sorted(files)):
                self.assertNotIn("numbers_mib", self.from_base(files).split("; "))
        self.assertEqual(self.from_base({"src/primitives/hash.rs": HASH.replace("1", "2")}), EVERY_OTHER_TARGET)

    def test_a_change_no_rule_places_beside_the_engine_s_files_reaches_every_target(self) -> None:
        got = self.from_base({"Cargo.toml": CARGO + "\n# a comment\n", "src/primitives/bignum.rs": BIGNUM.replace("1", "3")})
        self.assertEqual(got, "every target")

    def test_a_whole_run_counts_the_target_and_a_run_may_name_it(self) -> None:
        chosen = speed_stage1.chosen_benches(CARGO)
        self.assertIn("numbers_mib", chosen)
        self.assertEqual(speed_stage1.selected_benches(CARGO, ""), (chosen, []))
        self.assertEqual(speed_stage1.selected_benches(CARGO, "numbers_mib"), (["numbers_mib"], [t for t in chosen if t != "numbers_mib"]))
        self.assertEqual(speed_stage1.selected_benches(CARGO, EVERY_OTHER_TARGET), ([t for t in chosen if t != "numbers_mib"], ["numbers_mib"]))

    def test_the_row_names_the_files_bignumber_s_source_reaches(self) -> None:
        # Derived from the code: `src/primitives/bignum.rs`, the files it declares, the modules of
        # `src/primitives/` its files name through `super::` (the engine seam, by every
        # declaration of that name, and from the engine the number modules), to every depth.
        folder = "src/primitives"
        mod = (ROOT / folder / "mod.rs").read_text(encoding="utf-8")
        declared: dict[str, list[str]] = {}
        for where, name in re.findall(r'(?:#\[path = "([^"]+)"\]\n)?(?:pub(?:\([a-z]+\))? )?mod (\w+);', mod):
            declared.setdefault(name, []).append(f"{folder}/{where}" if where else f"{folder}/{name}.rs")
        reached: set[str] = set()
        todo = ["bignum"]
        seen: set[str] = set()
        while todo:
            name = todo.pop()
            if name in seen:
                continue
            seen.add(name)
            for path in declared[name]:
                if not (ROOT / path).is_file():
                    self.assertTrue((ROOT / folder / name / "mod.rs").is_file(), path)
                    reached.add(f"{folder}/{name}/")
                    continue
                files = [path]
                while files:
                    file = files.pop()
                    reached.add(file)
                    text = (ROOT / file).read_text(encoding="utf-8")
                    files += [c for c, out in speed_stage1.declared_modules(file, text) if not out and (ROOT / c).is_file()]
                    todo += [m for m in re.findall(r"\bsuper::(\w+)", text) if m in declared]
        self.assertEqual(reached, {
            "src/primitives/bignum.rs", "src/primitives/bignum_arith.rs", "src/primitives/bignum_inner.rs",
            "src/primitives/bignum_engine_int.rs", "src/primitives/number/",
        })
        listed = PATH_TARGETS["numbers_mib"]
        for path in sorted(reached):
            with self.subTest(path=path):
                self.assertTrue(any(path == entry or speed_stage1.path_reaches(entry, path) for entry in listed))
        for entry in listed:
            with self.subTest(entry=entry):
                self.assertTrue(any(path == entry or speed_stage1.path_reaches(entry, path) for path in reached))

    def test_the_target_s_source_names_bignumber_and_no_other_module(self) -> None:
        files = speed_stage1.bench_files(ROOT, None)["numbers_mib"]
        self.assertEqual(files, {"benches/numbers_mib.rs", "benches/support/number_operands.rs"})
        bench = (ROOT / "benches/numbers_mib.rs").read_text(encoding="utf-8")
        self.assertNotIn("bsv_rs::", bench)
        support = (ROOT / "benches/support/number_operands.rs").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"bsv_rs::[\w:]+", support), ["bsv_rs::primitives::BigNumber"])
        # Its six rows, under the names they had in `numbers`, and no row of that size left there.
        groups = re.findall(r'flat\(c, "([^"]+)"\)', bench)
        self.assertEqual(groups, ["numbers/mul", "numbers/sqr", "numbers/divrem"])
        self.assertEqual(bench.count('BenchmarkId::new("oracle", n)'), 3)
        self.assertEqual(bench.count('BenchmarkId::new("engine", n)'), 3)
        self.assertIn("const MIB: usize = 1 << 20;", bench)
        self.assertNotIn("1 << 20", (ROOT / "benches/numbers.rs").read_text(encoding="utf-8"))


class BenchMap(unittest.TestCase):
    """The pin: every bench target of the manifest is in the map's table or in `EXCLUDED` with its
    reason, and the table names no target the manifest does not declare."""

    def faults(self, readme: str, manifest: str) -> list[str]:
        table = speed_stage1.bench_map(readme)
        names = speed_stage1.bench_names(manifest)
        faults = [f"`{n}` is in neither the map nor EXCLUDED" for n in names if n not in table and not speed_stage1.EXCLUDED.get(n, "").strip()]
        faults += [f"the map names `{t}`, no bench target" for t in table if t not in names]
        faults += [f"EXCLUDED names `{t}`, no bench target" for t in speed_stage1.EXCLUDED if t not in names]
        return faults

    def test_the_map_and_the_manifest_agree(self) -> None:
        self.assertEqual(self.faults(README, CARGO), [])
        self.assertEqual(set(speed_stage1.bench_map(README)), set(speed_stage1.bench_names(CARGO)))

    def test_a_target_missing_from_both_is_refused(self) -> None:
        manifest = CARGO + '\n[[bench]]\nname = "new_bench"\n'
        self.assertEqual(self.faults(README, manifest), ["`new_bench` is in neither the map nor EXCLUDED"])

    def test_a_row_dropped_for_a_bench_not_excluded_is_refused(self) -> None:
        row = "| `wire_codec` | `wallet`, `transaction`, `script`, `block`, `primitives` | `tests/fixtures/wire/` |\n"
        self.assertIn(row, README)
        self.assertEqual(self.faults(README.replace(row, ""), CARGO), ["`wire_codec` is in neither the map nor EXCLUDED"])

    def test_a_target_the_manifest_lacks_is_refused(self) -> None:
        readme = README.replace("| `wire_codec` |", "| `wire_codec`, `old_bench` |", 1)
        self.assertEqual(self.faults(readme, CARGO), ["the map names `old_bench`, no bench target"])

    def test_a_readme_without_the_map_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            speed_stage1.bench_map(README.replace(speed_stage1.MAP_HEADING, "## The map"))


class TimingToolNotCounted(unittest.TestCase):
    """#1346: the benches `tools/bench-compare` holds as read by no count (`counts::NOT_COUNTED`,
    its `HOSTED_SKIP`) are the benches of its inventory that `EXCLUDED` names, read from the
    mapping itself, whatever its text."""

    def test_the_timing_tools_benches_not_counted_are_the_excluded_ones_of_its_inventory_1346(self) -> None:
        tool = (ROOT / "tools/bench-compare/src/main.rs").read_text(encoding="utf-8")
        inventory = re.search(r"const BENCHES: \[&str; \d+\] = \[(.*?)\];", tool, re.S)
        skip = re.search(r'const HOSTED_SKIP: &str = "([^"]+)";', tool)
        assert inventory is not None and skip is not None
        benches = re.findall(r'"([^"]+)"', inventory[1])
        self.assertEqual(len(benches), 11)
        self.assertEqual([b for b in benches if b in speed_stage1.EXCLUDED], [skip[1]])


class BenchReads(unittest.TestCase):
    """The pin of the map's third column: every path of the tree a bench target's sources name in
    a string literal is listed for that target, so a new run-time read cannot be added unseen."""

    def files(self) -> dict[str, set[str]]:
        return speed_stage1.bench_files(ROOT, None)

    def faults(self, files: dict[str, set[str]], planted: dict[str, str], readme: str = README) -> list[str]:
        def read(path: str) -> str | None:
            return planted[path] if path in planted else speed_stage1.file_at(ROOT, None, path)

        return speed_stage1.unlisted_reads(
            files, read, lambda name: (ROOT / name).exists(), lambda name: (ROOT / name).is_dir(), speed_stage1.bench_reads(readme)
        )

    def test_every_read_of_the_tree_is_listed(self) -> None:
        files = self.files()
        self.assertIn("benches/wire_codec/support.rs", files["wire_codec"])
        self.assertEqual(self.faults(files, {}), [])
        self.assertEqual(speed_stage1.bench_reads(README)["wire_codec"], ["tests/fixtures/wire/"])
        for name, listed in speed_stage1.bench_reads(README).items():
            for entry in listed:
                with self.subTest(target=name, read=entry):
                    self.assertTrue((ROOT / entry).is_dir() if entry.endswith("/") else (ROOT / entry).is_file())

    def test_the_wire_codec_read_unlisted_is_refused(self) -> None:
        readme = README.replace(" | `tests/fixtures/wire/` |", " | |", 1)
        self.assertNotEqual(readme, README)
        self.assertEqual(
            self.faults(self.files(), {}, readme),
            ["`benches/wire_codec/support.rs` of the bench target `wire_codec` reads `tests/fixtures/wire/`, which the map does not list for it"],
        )

    def test_a_planted_read_is_refused(self) -> None:
        files = self.files()
        root = "benches/merkle_path.rs"
        self.assertIn(root, files["merkle_path"])
        text = (ROOT / root).read_text(encoding="utf-8")
        for planted, read in (
            ('\nconst P: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/sighash.json");\n', "tests/vectors/sighash.json"),
            ('\nconst P: &[u8] = include_bytes!("../tests/vectors/drbg.json");\n', "tests/vectors/drbg.json"),
            ('\nconst P: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/sighash.json"));\n', "tests/vectors/sighash.json"),
            ('\nconst P: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/drbg.json"));\n', "tests/vectors/drbg.json"),
            ('\nfn p() -> std::path::PathBuf { std::path::Path::new("tests/fixtures/wire").join("x") }\n', "tests/fixtures/wire/"),
            # A join earlier on the line does not take the folder from a later `include_bytes!`.
            ('\nconst R: &str = env!("CARGO_MANIFEST_DIR"); const P: &[u8] = include_bytes!("../tests/vectors/drbg.json");\n', "tests/vectors/drbg.json"),
        ):
            with self.subTest(read=read):
                self.assertEqual(
                    self.faults(files, {root: text + planted}),
                    [f"`{root}` of the bench target `merkle_path` reads `{read}`, which the map does not list for it"],
                )

    def test_a_literal_that_names_no_path_of_the_tree_is_no_read(self) -> None:
        text = 'c.bench_function("merkle_path/verify_depth20_10000", f);\nlet _ = "tests/fixtures/none_here.json";\n'
        self.assertEqual(speed_stage1.tree_reads("benches/x.rs", text, lambda name: (ROOT / name).exists()), [])


class NarrowedBenches(unittest.TestCase):
    def test_none_counts_nothing_and_every_target_counts_all(self) -> None:
        chosen = speed_stage1.chosen_benches(CARGO)
        self.assertEqual(speed_stage1.selected_benches(CARGO, "none"), ([], chosen))
        self.assertEqual(speed_stage1.selected_benches(CARGO, "every target"), (chosen, []))
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(speed_stage1.main(["benches", "--tree", str(ROOT), "--only", "none"]), 0)
        self.assertIn("count=0", out.getvalue().splitlines())


class Verdict(unittest.TestCase):
    def read(self, base_rows: dict, head_rows: dict, again_rows: dict | None = None) -> list[str]:
        found = [cell("base", base_rows), cell("head", head_rows), cell("again", again_rows or base_rows)]
        return speed_stage1.verdict_lines(speed_stage1.compare(found, A, B, ["script_bench"], []))

    def test_an_unchanged_pair_is_level(self) -> None:
        self.assertEqual(self.read(UNCHANGED, UNCHANGED), ["rows 2 moved 0 faster 0 slower 0 new 0 removed 0"])

    def test_one_more_allocation_is_slower_and_named(self) -> None:
        self.assertEqual(
            self.read(UNCHANGED, PLANTED),
            ["rows 2 moved 1 faster 0 slower 1 new 0 removed 0", f"SLOWER {ROW}: instructions 1873 to 1960, blocks 2 to 3, bytes 50 to 66"],
        )

    def test_instructions_move_a_row_only_past_both_bounds(self) -> None:
        # past both bounds; and 51 instructions, past 50 but under 1 percent of 10,000
        base = {ROW: counts(100_000, 2, 50), OTHER: counts(10_000, 3, 120)}
        head = {ROW: counts(101_001, 2, 50), OTHER: counts(10_051, 3, 120)}
        self.assertEqual(self.read(base, head)[0], "rows 2 moved 2 faster 0 slower 1 new 0 removed 0")
        # exactly 1 percent, and a fall under 1 percent: level both
        head = {ROW: counts(101_000, 2, 50), OTHER: counts(9_949, 3, 120)}
        self.assertEqual(self.read(base, head)[0], "rows 2 moved 2 faster 0 slower 0 new 0 removed 0")
        # instructions falling past both bounds, and one heap byte fewer
        head = {ROW: counts(98_999, 2, 50), OTHER: counts(10_000, 3, 119)}
        self.assertEqual(self.read(base, head)[0], "rows 2 moved 2 faster 2 slower 0 new 0 removed 0")

    def test_a_row_not_exact_is_read_neither_way(self) -> None:
        lines = self.read(UNCHANGED, PLANTED, again_rows={ROW: counts(1874, 2, 50), OTHER: counts(4021, 3, 120)})
        self.assertEqual(lines[0], "rows 2 moved 0 faster 0 slower 0 new 0 removed 0")
        self.assertTrue(lines[1].startswith(f"NOT EXACT {ROW}:"))

    def test_the_rule_is_the_one_the_speed_loop_states(self) -> None:
        doc = " ".join((ROOT / "docs" / "SPEED-LOOP.md").read_text(encoding="utf-8").split())
        phrase = (
            f"its instructions at B rise over A's by more than {speed_stage1.SLOWER_PERCENT} percent and by "
            f"more than {speed_stage1.SLOWER_INSTRUCTIONS} instructions, or its heap blocks or its heap bytes rise at all"
        )
        self.assertIn(phrase, doc)

    def test_the_command_prints_the_line_and_exits_by_the_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "stage1.json"
            result = speed_stage1.compare([cell("base", UNCHANGED), cell("head", PLANTED), cell("again", UNCHANGED)], A, B, ["script_bench"], [])
            path.write_text(json.dumps(result), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(speed_stage1.main(["verdict", str(path)]), 1)
            self.assertEqual(out.getvalue().splitlines()[:2], [f"VERDICT: SLOWER (`{ROW}`)", "rows 2 moved 1 faster 0 slower 1 new 0 removed 0"])
            result = speed_stage1.compare([cell("base", UNCHANGED), cell("head", PLANTED)], A, B, ["script_bench"], [])
            self.assertTrue(result["refused"])
            path.write_text(json.dumps(result), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(speed_stage1.main(["verdict", str(path)]), 1)
            refused = [line for line in out.getvalue().splitlines() if line.startswith("REFUSED ")]
            self.assertEqual(refused, [f"REFUSED {reason}" for reason in result["refused"]])

    def test_a_run_that_counted_no_target_says_so(self) -> None:
        result = speed_stage1.compare([], A, B, [], [], speed_stage1.chosen_benches(CARGO))
        lines = speed_stage1.verdict_lines(result)
        self.assertEqual(lines[0], "rows 0 moved 0 faster 0 slower 0 new 0 removed 0")
        self.assertIn(speed_stage1.NO_TARGET_COUNTED, lines)
        counted = speed_stage1.compare([cell("base", UNCHANGED), cell("head", UNCHANGED), cell("again", UNCHANGED)], A, B, ["script_bench"], [])
        self.assertNotIn(speed_stage1.NO_TARGET_COUNTED, speed_stage1.verdict_lines(counted))

    def test_compare_prints_the_heading_first_and_the_verdict_last(self) -> None:
        for units, heading in ((1, "Built with the bench profile's codegen units set to 1 on every side."),
                               (None, "Built with the bench profile as each commit's manifest sets it.")):
            with self.subTest(units=units), tempfile.TemporaryDirectory() as folder:
                cells = Path(folder) / "cells"
                cells.mkdir()
                for side, rows in (("base", UNCHANGED), ("head", PLANTED), ("again", UNCHANGED)):
                    (cells / f"script_bench-{side}.json").write_text(json.dumps(cell(side, rows, codegen_units=units)), encoding="utf-8")
                argv = ["compare", "--cells", str(cells), "--base", A, "--head", B, "--benches", '["script_bench"]']
                argv += ["--output", str(Path(folder) / "stage1.json")]
                out = io.StringIO()
                with redirect_stdout(out):
                    self.assertEqual(speed_stage1.main(argv), 0)
                lines = out.getvalue().splitlines()
                self.assertEqual(lines[0], heading)
                self.assertEqual(lines[-1], "rows 2 moved 1 faster 0 slower 1 new 0 removed 0")



# A row read faster by its counts: its instructions fall past both bounds.
FASTER = {ROW: counts(1700, 2, 50), OTHER: counts(4021, 3, 120)}
# The other row one heap byte dearer at B, its instructions unmoved.
HEAP_ALONE = {ROW: counts(1700, 2, 50), OTHER: counts(4021, 3, 121)}


class RunVerdict(unittest.TestCase):
    """The run's one verdict line (#1183; docs/SPEED-LOOP.md, "The run's verdict"), read by
    `run_verdict`, the function the `verdict` command prints and exits by and the workflow's
    last step runs: each word, and each planted fault that must not read green."""

    def judged(self, head: dict, claimed: list[str], again: dict | None = None, features: str | None = None) -> tuple[str, int, list[str]]:
        found = [cell("base", UNCHANGED), cell("head", head, **({} if features is None else {"features": features})), cell("again", again or UNCHANGED)]
        result = speed_stage1.compare(found, A, B, ["script_bench"], claimed)
        line, green = speed_stage1.run_verdict(result)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "stage1.json"
            path.write_text(json.dumps(result), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = speed_stage1.main(["verdict", str(path)])
        printed = out.getvalue().splitlines()
        # the command prints the function's line first and exits by its colour
        self.assertEqual((printed[0], code), (line, 0 if green else 1))
        return line, code, printed

    def test_every_claimed_row_faster_and_none_slower_is_keep(self) -> None:
        self.assertEqual(self.judged(FASTER, [ROW])[:2], ("VERDICT: KEEP", 0))

    def test_a_claimed_row_level_is_drop(self) -> None:
        self.assertEqual(self.judged(UNCHANGED, [ROW])[:2], (f"VERDICT: DROP (claimed not faster: `{ROW}`; slower: none)", 1))

    def test_a_claimed_row_slower_is_drop(self) -> None:
        self.assertEqual(self.judged(PLANTED, [ROW])[:2], (f"VERDICT: DROP (claimed not faster: `{ROW}`; slower: `{ROW}`)", 1))

    def test_an_unclaimed_row_slower_by_its_heap_alone_is_drop(self) -> None:
        line, code, printed = self.judged(HEAP_ALONE, [ROW])
        self.assertEqual((line, code), (f"VERDICT: DROP (claimed not faster: none; slower: `{OTHER}`)", 1))
        # the summary names the row and its counts beside the line
        self.assertIn(f"SLOWER {OTHER}: bytes 120 to 121", printed)

    def test_a_run_that_claims_no_row_is_level_or_slower(self) -> None:
        self.assertEqual(self.judged(UNCHANGED, [])[:2], ("VERDICT: LEVEL", 0))
        # a faster row claims nothing: still level
        self.assertEqual(self.judged(FASTER, [])[:2], ("VERDICT: LEVEL", 0))
        self.assertEqual(self.judged(HEAP_ALONE, [])[:2], (f"VERDICT: SLOWER (`{OTHER}`)", 1))
        self.assertEqual(self.judged(PLANTED, [])[:2], (f"VERDICT: SLOWER (`{ROW}`)", 1))

    def verdict_of(self, result: dict) -> tuple[str, int, list[str]]:
        """The `verdict` command's first line, exit and lines on a written `stage1.json`."""
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "stage1.json"
            path.write_text(json.dumps(result), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = speed_stage1.main(["verdict", str(path)])
        printed = out.getvalue().splitlines()
        return printed[0], code, printed

    def test_1183_a_run_that_selected_no_bench_is_no_row_read_and_red(self) -> None:
        # run 49943087469: no bench selected, `rows 0`, and the line read `VERDICT: LEVEL`, green
        result = speed_stage1.compare([], A, B, [], [], speed_stage1.chosen_benches(CARGO))
        line, code, printed = self.verdict_of(result)
        self.assertEqual((line, code), ("VERDICT: NO ROW READ (no bench target was selected, so none was built or counted)", 1))
        self.assertEqual(printed[1], "rows 0 moved 0 faster 0 slower 0 new 0 removed 0")
        self.assertIn(speed_stage1.NO_TARGET_COUNTED, printed)
        # with rows claimed too: the line says no row was read, never `LEVEL`
        self.assertEqual(speed_stage1.run_verdict(speed_stage1.compare([], A, B, [], [ROW]))[1], False)

    def test_1183_a_run_whose_benches_listed_no_row_is_no_row_read(self) -> None:
        found = [cell("base", {}), cell("head", {}), cell("again", {})]
        line, code, _ = self.verdict_of(speed_stage1.compare(found, A, B, ["script_bench"], []))
        self.assertEqual((line, code), ("VERDICT: NO ROW READ (the bench targets counted listed no row: script_bench)", 1))

    def test_1183_a_run_whose_rows_stood_on_one_side_alone_is_no_row_read(self) -> None:
        found = [cell("base", {}), cell("head", {ROW: counts(10, 1, 1)}), cell("again", {})]
        result = speed_stage1.compare(found, A, B, ["script_bench"], [])
        self.assertEqual(result["new"], [ROW])
        line, code, _ = self.verdict_of(result)
        self.assertEqual((line, code), ("VERDICT: NO ROW READ (every row read stood on one side alone: new 1, removed 0)", 1))

    def test_1183_a_record_run_or_a_refusal_with_no_row(self) -> None:
        # a record of two builds that read no row records nothing: not green
        found = [cell("base", {}), cell("head", {}, features="wallet,a8-numbers"), cell("again", {})]
        result = speed_stage1.compare(found, A, B, ["script_bench"], [])
        self.assertTrue(result["record_only"])
        self.assertEqual(self.verdict_of(result)[:2], ("VERDICT: NO ROW READ (the bench targets counted listed no row: script_bench)", 1))
        # a refusal is read first, as before
        refused = speed_stage1.compare([cell("base", {})], A, B, ["script_bench"], [])
        self.assertTrue(self.verdict_of(refused)[0].startswith("VERDICT: UNJUDGED (refused: "))

    def test_a_record_run_with_a_slower_row_is_still_green(self) -> None:
        line, code, printed = self.judged(PLANTED, [ROW], features="wallet,a8-sample")
        self.assertEqual((line, code), ("VERDICT: RECORD ONLY", 0))
        self.assertIn(f"SLOWER {ROW}: instructions 1873 to 1960, blocks 2 to 3, bytes 50 to 66", printed)

    def test_a_record_run_with_a_row_not_exact_is_record_only(self) -> None:
        # a record judges no row, so a row not exact hides no verdict: `RECORD ONLY` is read first
        shaken = {ROW: counts(1874, 2, 50), OTHER: counts(4021, 3, 120)}
        line, code, printed = self.judged(FASTER, [ROW], again=shaken, features="wallet,a8-sample")
        self.assertEqual((line, code), ("VERDICT: RECORD ONLY", 0))
        self.assertTrue(any(row.startswith(f"NOT EXACT {ROW}:") for row in printed))

    def test_a_row_not_exact_is_unjudged_claimed_or_not(self) -> None:
        shaken = {ROW: counts(1874, 2, 50), OTHER: counts(4021, 3, 120)}
        for claimed in ([ROW], [], [OTHER]):
            with self.subTest(claimed=claimed):
                # B faster on every row it claims, A' read apart from A on ROW
                self.assertEqual(self.judged(FASTER if claimed != [OTHER] else UNCHANGED, claimed, again=shaken)[:2],
                                 (f"VERDICT: UNJUDGED (not exact: `{ROW}`)", 1))

    def test_a_claimed_row_not_read_or_read_on_one_side_is_unjudged(self) -> None:
        self.assertEqual(self.judged(FASTER, [ROW, "Script Parsing/absent"])[:2],
                         ("VERDICT: UNJUDGED (claimed and not read: `Script Parsing/absent`)", 1))
        one_side = {**FASTER, "Script Parsing/new": counts(10, 1, 1)}
        self.assertEqual(self.judged(one_side, [ROW, "Script Parsing/new"])[:2],
                         ("VERDICT: UNJUDGED (claimed and read on one side alone: `Script Parsing/new`)", 1))

    def test_a_refusal_or_no_record_is_unjudged(self) -> None:
        result = speed_stage1.compare([cell("base", UNCHANGED), cell("head", FASTER)], A, B, ["script_bench"], [ROW])
        line, green = speed_stage1.run_verdict(result)
        self.assertFalse(green)
        self.assertTrue(line.startswith("VERDICT: UNJUDGED (refused: "), line)
        # a refused record of two builds is no record: refused first
        result["verdict"], result["record_only"] = "record", True
        self.assertFalse(speed_stage1.run_verdict(result)[1])
        with tempfile.TemporaryDirectory() as folder:
            out = io.StringIO()
            with redirect_stdout(out):
                code = speed_stage1.main(["verdict", str(Path(folder) / "stage1.json")])
            self.assertEqual(code, 1)
            self.assertTrue(out.getvalue().startswith("VERDICT: UNJUDGED (no stage1.json to read: "))

    def test_the_verdict_step_runs_after_the_upload_and_whatever_came_before(self) -> None:
        self.assertEqual(verdict_step_refusals(WORKFLOW.read_text(encoding="utf-8")), [])

    def test_a_verdict_step_moved_or_dropped_is_refused(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        verdict = text[text.index("      # The run's verdict, one line"):]
        upload = text[text.index("      - name: Upload stage1.json"):text.index("      # The run's verdict, one line")]
        moved = text.replace(upload, "").replace(verdict, verdict + "\n" + upload.rstrip("\n") + "\n")
        self.assertIn("the verdict step comes before the upload of stage1.json", verdict_step_refusals(moved))
        no_always = text.replace("      - name: Say the verdict\n        if: always()\n", "      - name: Say the verdict\n")
        self.assertIn("the verdict step does not run under `always()`", verdict_step_refusals(no_always))
        upload_cut = text.replace("      - name: Upload stage1.json\n        if: always()\n", "      - name: Upload stage1.json\n")
        self.assertIn("the upload of stage1.json does not run under `always()`", verdict_step_refusals(upload_cut))
        not_ending = text.replace('verdict "$RUNNER_TEMP/stage1/stage1.json" | tee', 'verdict "$RUNNER_TEMP/stage1/stage1.json" || true | tee')
        self.assertIn("the verdict step does not end by the verdict command", verdict_step_refusals(not_ending))
        self.assertIn("no verdict step", verdict_step_refusals(text.replace(verdict, "")))
        for at in ("      - name: Say the verdict\n", "    timeout-minutes: 10\n"):
            going_on = text.replace(at, at + ("        continue-on-error: true\n" if at.startswith("      -") else "    continue-on-error: true\n"))
            self.assertNotEqual(going_on, text)
            self.assertIn("the job `stage1` or a step of it continues on an error", verdict_step_refusals(going_on))
        # a checkout's try that no later step tries again
        # the job `stage1` comes last: its last try's condition cut
        head, cut, tail = text.rpartition("        if: steps.checkout-1-try-2.outcome == 'failure'\n")
        lone = head + tail
        self.assertEqual(lone.count("checkout-1-try-2.outcome"), text.count("checkout-1-try-2.outcome") - 1)
        self.assertIn("the job `stage1` or a step of it continues on an error", verdict_step_refusals(lone))


def verdict_step_refusals(workflow: str) -> list[str]:
    """What the job `stage1` must hold of its verdict: the step that runs `verdict` comes after
    the upload of stage1.json, both under `always()`, and the step's command is the verdict's
    own, piped to the summary alone (`pipefail` keeps its exit)."""
    job = speed_guards.job_text(workflow, "stage1")
    steps = job.split("\n      - ")[1:]
    upload = next((i for i, step in enumerate(steps) if step.startswith("name: Upload stage1.json")), None)
    verdict = next((i for i, step in enumerate(steps) if "speed_stage1.py verdict" in step), None)
    if verdict is None:
        return ["no verdict step"]
    refusals = []
    if upload is None or upload > verdict:
        refusals.append("the verdict step comes before the upload of stage1.json")
    if upload is not None and "\n        if: always()\n" not in steps[upload]:
        refusals.append("the upload of stage1.json does not run under `always()`")
    if "\n        if: always()\n" not in steps[verdict]:
        refusals.append("the verdict step does not run under `always()`")
    command = 'python3 -I -B guards/.github/scripts/speed_stage1.py verdict "$RUNNER_TEMP/stage1/stage1.json" | tee -a "$GITHUB_STEP_SUMMARY"'
    lines = [line.strip() for line in steps[verdict].splitlines()]
    if "set -euo pipefail" not in lines or command not in lines:
        refusals.append("the verdict step does not end by the verdict command")
    if verdict != len(steps) - 1:
        refusals.append("a step follows the verdict step")
    # a step or a job that goes on past its error ends green whatever the line said; a checkout's
    # try alone may, when a later step tries again on its failure (the last try never does)
    retried = [
        step for i, step in enumerate(steps)
        if "\n        continue-on-error: true\n" in step and "\n        uses: actions/checkout@" in step
        and (found := re.search(r"\n        id: (\S+)\n", step)) is not None
        and any(f"\n        if: steps.{found.group(1)}.outcome == 'failure'\n" in later for later in steps[i + 1:])
    ]
    rest = job
    for step in retried:
        rest = rest.replace(step, "")
    if "continue-on-error" in rest:
        refusals.append("the job `stage1` or a step of it continues on an error")
    return refusals

class CodegenUnits(unittest.TestCase):
    def test_the_setting_is_read_and_refused_out_of_form(self) -> None:
        self.assertIsNone(speed_stage1.codegen_units(""))
        self.assertEqual(speed_stage1.codegen_units("1"), 1)
        for bad in ("0", "-1", "one", "257", "1.5"):
            with self.assertRaises(ValueError):
                speed_stage1.codegen_units(bad)

    def test_the_build_sets_the_profile_only_when_asked(self) -> None:
        env = speed_stage1.build_env({"PATH": "/bin", speed_stage1.CODEGEN_UNITS_ENV: "16"}, None)
        self.assertNotIn(speed_stage1.CODEGEN_UNITS_ENV, env)
        self.assertEqual(speed_stage1.build_env({"PATH": "/bin"}, 1)[speed_stage1.CODEGEN_UNITS_ENV], "1")

    def test_build_hands_cargo_the_setting_on_both_sides_alike(self) -> None:
        artifact = json.dumps({"reason": "compiler-artifact", "target": {"name": "script_bench", "kind": ["bench"]}, "executable": "/x/script_bench"})
        for units in (1, None):
            with (
                self.subTest(units=units),
                mock.patch.dict(os.environ, {speed_stage1.CODEGEN_UNITS_ENV: "16"}),
                mock.patch.object(speed_stage1.subprocess, "run", return_value=mock.Mock(stdout=artifact + "\n")) as run,
            ):
                for tree in (Path("a"), Path("b")):
                    self.assertEqual(speed_stage1.build(tree, "script_bench", units), Path("/x/script_bench"))
                envs = [call.kwargs["env"] for call in run.call_args_list]
                self.assertEqual([call.kwargs["cwd"] for call in run.call_args_list], [Path("a"), Path("b")])
                self.assertEqual(len(envs), 2)
                for env in envs:
                    self.assertEqual(env.get(speed_stage1.CODEGEN_UNITS_ENV), None if units is None else str(units))
                    self.assertEqual(env["PATH"], os.environ["PATH"])

    def test_cells_of_two_settings_are_refused_and_the_heading_names_the_build(self) -> None:
        one = [cell("base", UNCHANGED, codegen_units=1), cell("head", UNCHANGED, codegen_units=1), cell("again", UNCHANGED, codegen_units=1)]
        result = speed_stage1.compare(one, A, B, ["script_bench"], [])
        self.assertEqual(result["refused"], [])
        self.assertEqual(speed_stage1.build_heading(result), "Built with the bench profile's codegen units set to 1 on every side.")
        plain = speed_stage1.compare([cell("base", UNCHANGED), cell("head", UNCHANGED), cell("again", UNCHANGED)], A, B, ["script_bench"], [])
        self.assertEqual(speed_stage1.build_heading(plain), "Built with the bench profile as each commit's manifest sets it.")
        mixed = speed_stage1.compare([cell("base", UNCHANGED, codegen_units=1), cell("head", UNCHANGED), cell("again", UNCHANGED, codegen_units=1)], A, B, ["script_bench"], [])
        self.assertEqual(
            mixed["refused"],
            ["the cells were built under more than one setting of the bench profile's codegen units: 1, as each commit's manifest sets it"],
        )

    def test_the_heading_names_no_build_it_did_not_read(self) -> None:
        empty = speed_stage1.compare([], A, B, [], [])
        self.assertEqual(speed_stage1.build_heading(empty), "No cell was read: the run names no build.")
        for units, named in ((None, "1, as each commit's manifest sets it"), (16, "1, 16")):
            with self.subTest(units=units):
                cells = [cell("base", UNCHANGED, codegen_units=1), cell("head", UNCHANGED, codegen_units=units), cell("again", UNCHANGED, codegen_units=1)]
                mixed = speed_stage1.compare(cells, A, B, ["script_bench"], [])
                self.assertEqual(
                    speed_stage1.build_heading(mixed),
                    f"Built with more than one setting of the bench profile's codegen units: {named}.",
                )

    def test_measure_passes_the_setting_to_the_build(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            tree = Path(folder)
            (tree / "Cargo.toml").write_text('[package]\nname = "x"\n\n[[bench]]\nname = "script_bench"\n', encoding="utf-8")
            exe = tree / "script_bench"
            exe.write_text("#!/bin/sh\n", encoding="utf-8")
            exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
            output = tree / "cell.json"
            argv = ["measure", "--tree", str(tree), "--bench", "script_bench", "--side", "base", "--sha", A]
            argv += ["--scratch", str(tree / "scratch"), "--output", str(output), "--codegen-units", "1"]
            with (
                mock.patch.object(speed_stage1, "build", return_value=exe) as build,
                mock.patch.object(speed_stage1, "build_shim"),
                mock.patch.object(speed_stage1, "version", side_effect=lambda command: f"{command[0]} 1"),
                redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(speed_stage1.main(argv), 0)
            build.assert_called_once_with(tree, "script_bench", 1, speed_stage1.DEFAULT_LINK_LAYOUT, speed_stage1.FEATURES)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["codegen_units"], 1)

    def test_measure_builds_with_one_unit_unless_asked_otherwise(self) -> None:
        for given, expected in (([], 1), (["--codegen-units", "16"], 16), (["--codegen-units", ""], None)):
            with self.subTest(given=given), tempfile.TemporaryDirectory() as folder:
                tree = Path(folder)
                (tree / "Cargo.toml").write_text('[package]\nname = "x"\n\n[[bench]]\nname = "script_bench"\n', encoding="utf-8")
                exe = tree / "script_bench"
                exe.write_text("#!/bin/sh\n", encoding="utf-8")
                exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
                output = tree / "cell.json"
                argv = ["measure", "--tree", str(tree), "--bench", "script_bench", "--side", "base", "--sha", A]
                argv += ["--scratch", str(tree / "scratch"), "--output", str(output), *given]
                with (
                    mock.patch.object(speed_stage1, "build", return_value=exe) as build,
                    mock.patch.object(speed_stage1, "build_shim"),
                    mock.patch.object(speed_stage1, "version", side_effect=lambda command: f"{command[0]} 1"),
                    redirect_stdout(io.StringIO()),
                ):
                    self.assertEqual(speed_stage1.main(argv), 0)
                build.assert_called_once_with(tree, "script_bench", expected, speed_stage1.DEFAULT_LINK_LAYOUT, speed_stage1.FEATURES)
                self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["codegen_units"], expected)

    def test_the_workflow_builds_with_one_unit_by_default(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        block = workflow.split("      codegen_units:\n", 1)[1].split("\n\n", 1)[0]
        self.assertIn("        default: '1'", block.splitlines())
        self.assertEqual(speed_stage1.DEFAULT_CODEGEN_UNITS, "1")

    def test_the_heading_of_lost_cells_claims_no_build(self) -> None:
        # the count jobs ran and no cell arrived: a bench may have been built, so the heading
        # says what was read and nothing of what was built
        lost = speed_stage1.compare([], A, B, ["script_bench"], [])
        self.assertEqual(lost["refused"], [f"script_bench on {side}: 0 cells, not one" for side in speed_stage1.SIDES])
        self.assertEqual(speed_stage1.build_heading(lost), "No cell was read: the run names no build.")
        self.assertNotIn("built", speed_stage1.build_heading(lost))

    def workflow_shell(self, opens: str, ends: str) -> str:
        """The workflow's shell from its one line that opens with `opens` and names the input's
        variable to the next line that ends with `ends`, each line less its indent."""
        lines = [line.strip() for line in WORKFLOW.read_text(encoding="utf-8").splitlines()]
        opening = [at for at, line in enumerate(lines) if line.startswith(opens) and '"$CODEGEN_UNITS"' in line]
        self.assertEqual(len(opening), 1, opens)
        closing = [at for at, line in enumerate(lines) if at >= opening[0] and line.endswith(ends)]
        self.assertTrue(closing, ends)
        return "\n".join(lines[opening[0] : closing[0] + 1])

    def dispatched(self, shell: str, value: str) -> subprocess.CompletedProcess[str]:
        """The workflow's shell run under bash, as its steps run it, for one value of the input."""
        return subprocess.run(
            ["bash", "-c", "set -euo pipefail\n" + shell],
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "CODEGEN_UNITS": value},
            check=False,
            capture_output=True,
            text=True,
        )

    def test_the_workflow_takes_a_number_or_the_word_and_nothing_else(self) -> None:
        check = self.workflow_shell("[[ ", "exit 1; }")
        for value in (MANIFEST_WORD, "1", "2", "16", "99", "100", "256"):
            with self.subTest(taken=value):
                ran = self.dispatched(check, value)
                self.assertEqual((ran.returncode, ran.stderr), (0, ""))
        # an input sent empty never reaches the check (the dispatch is given the default), and
        # the check takes no empty value for the manifest's build
        for value in ("", "0", "257", "999", "1000", "01", "-1", "1.5", " 1", "1 ", "1\n", "16 units", "Manifest", "MANIFEST", "manifest ", "manifests", "as the manifest sets it", "none", "default"):
            with self.subTest(refused=value):
                ran = self.dispatched(check, value)
                self.assertEqual(ran.returncode, 1)
                self.assertEqual(
                    ran.stderr,
                    f"::error::codegen_units `{value}` is neither a whole number from 1 to 256 nor the word `{MANIFEST_WORD}`\n",
                )

    def test_the_workflow_hands_measure_an_empty_setting_for_the_word(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn('--codegen-units "$units"', workflow)
        self.assertNotIn('--codegen-units "$CODEGEN_UNITS"', workflow)
        hand = self.workflow_shell("units=", "fi") + '\nprintf "%s" "$units"'
        for value, setting, built in ((MANIFEST_WORD, "", None), ("1", "1", 1), ("16", "16", 16), ("256", "256", 256)):
            with self.subTest(value=value):
                ran = self.dispatched(hand, value)
                self.assertEqual((ran.returncode, ran.stdout, ran.stderr), (0, setting, ""))
                # what `measure` builds for the setting it is handed
                self.assertEqual(speed_stage1.codegen_units(ran.stdout), built)
        # the word is no setting of the script's own: only the workflow reads it
        with self.assertRaises(ValueError):
            speed_stage1.codegen_units(MANIFEST_WORD)


class LinkLayout(unittest.TestCase):
    """How the counted bench build is linked: one setting on every side, recorded in the cell,
    and cells of two settings refused by name."""

    def tree(self, folder: str) -> tuple[Path, Path]:
        tree = Path(folder)
        (tree / "Cargo.toml").write_text('[package]\nname = "x"\n\n[[bench]]\nname = "script_bench"\n', encoding="utf-8")
        exe = tree / "script_bench"
        exe.write_text("#!/bin/sh\n", encoding="utf-8")
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
        return tree, exe

    def test_each_setting_adds_its_flags_after_the_job_s_and_unchanged_adds_none(self) -> None:
        # the system linker by default: every side of the hosted runs of 2026-12-10 under it counted
        self.assertEqual(speed_stage1.DEFAULT_LINK_LAYOUT, "system-linker")
        self.assertEqual(
            {name: flags for name, (flags, _) in speed_stage1.LINK_LAYOUTS.items()},
            {
                "system-linker": ["-C", "linker-features=-lld"],
                "unchanged": [],
            },
        )
        plain = {"PATH": "/bin"}
        self.assertEqual(speed_stage1.build_env(plain, 1, "unchanged"), {"PATH": "/bin", speed_stage1.CODEGEN_UNITS_ENV: "1"})
        self.assertEqual(speed_stage1.build_env(plain, 1), speed_stage1.build_env(plain, 1, "unchanged"))
        self.assertEqual(speed_stage1.build_env(plain, None, "system-linker")["RUSTFLAGS"], "-C linker-features=-lld")
        kept = speed_stage1.build_env({"RUSTFLAGS": "-C target-cpu=x86-64"}, None, "system-linker")
        self.assertEqual(kept["RUSTFLAGS"], "-C target-cpu=x86-64 -C linker-features=-lld")
        encoded = speed_stage1.build_env({"CARGO_ENCODED_RUSTFLAGS": "-Cdebuginfo=0"}, None, "system-linker")
        self.assertEqual(
            encoded["CARGO_ENCODED_RUSTFLAGS"].split("\x1f"),
            ["-Cdebuginfo=0", "-C", "linker-features=-lld"],
        )
        self.assertNotIn("RUSTFLAGS", encoded)
        self.assertEqual(speed_stage1.build_env({"RUSTFLAGS": "-C x"}, None, "unchanged")["RUSTFLAGS"], "-C x")

    def test_build_hands_cargo_the_layout_on_both_sides_alike(self) -> None:
        artifact = json.dumps({"reason": "compiler-artifact", "target": {"name": "script_bench", "kind": ["bench"]}, "executable": "/x/script_bench"})
        for layout in speed_stage1.LINK_LAYOUTS:
            with (
                self.subTest(layout=layout),
                mock.patch.dict(os.environ, {"RUSTFLAGS": ""}),
                mock.patch.object(speed_stage1.subprocess, "run", return_value=mock.Mock(stdout=artifact + "\n")) as run,
            ):
                os.environ.pop("CARGO_ENCODED_RUSTFLAGS", None)
                for tree in (Path("a"), Path("b")):
                    speed_stage1.build(tree, "script_bench", 1, layout)
                flags = [call.kwargs["env"].get("RUSTFLAGS", "").split() for call in run.call_args_list]
                self.assertEqual(flags, [speed_stage1.LINK_LAYOUTS[layout][0]] * 2)

    def test_measure_links_by_the_default_unless_asked_and_records_the_setting(self) -> None:
        for given, expected in (([], "system-linker"), (["--link-layout", "system-linker"], "system-linker"), (["--link-layout", "unchanged"], "unchanged")):
            with self.subTest(given=given), tempfile.TemporaryDirectory() as folder:
                tree, exe = self.tree(folder)
                output = tree / "cell.json"
                argv = ["measure", "--tree", str(tree), "--bench", "script_bench", "--side", "base", "--sha", A]
                argv += ["--scratch", str(tree / "scratch"), "--output", str(output), *given]
                with (
                    mock.patch.object(speed_stage1, "build", return_value=exe) as build,
                    mock.patch.object(speed_stage1, "build_shim"),
                    mock.patch.object(speed_stage1, "version", side_effect=lambda command: f"{command[0]} 1"),
                    redirect_stdout(io.StringIO()),
                ):
                    self.assertEqual(speed_stage1.main(argv), 0)
                build.assert_called_once_with(tree, "script_bench", 1, expected, speed_stage1.FEATURES)
                self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["link_layout"], expected)

    def test_measure_refuses_a_setting_it_does_not_know(self) -> None:
        argv = ["measure", "--tree", ".", "--bench", "script_bench", "--side", "base", "--sha", A, "--output", "x.json"]
        # `separate-segments` among them: every side of the hosted runs linked so counted nothing
        for bad in ("", "lld", "System-Linker", "separate-segments", "separate-loadable-segments"):
            with self.subTest(bad=bad), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                speed_stage1.main([*argv, "--link-layout", bad])

    def test_cells_of_two_layouts_are_refused_in_words_that_name_them(self) -> None:
        one = [cell(side, UNCHANGED, link_layout="system-linker") for side in speed_stage1.SIDES]
        result = speed_stage1.compare(one, A, B, ["script_bench"], [])
        self.assertEqual((result["refused"], result["link_layout"]), ([], ["system-linker"]))
        self.assertEqual(
            speed_stage1.layout_heading(result),
            "Linked with the link layout system-linker (the system linker) on every side.",
        )
        mixed = [
            cell("base", UNCHANGED, link_layout="unchanged"),
            cell("head", UNCHANGED, link_layout="system-linker"),
            cell("again", UNCHANGED, link_layout="unchanged"),
        ]
        refused = speed_stage1.compare(mixed, A, B, ["script_bench"], [])
        self.assertEqual(
            refused["refused"],
            ["the cells were linked under more than one link layout: system-linker (the system linker), unchanged (the build's own layout)"],
        )
        self.assertEqual(
            speed_stage1.layout_heading(refused),
            "Linked under more than one link layout: system-linker (the system linker), unchanged (the build's own layout).",
        )
        # a cell that names no layout was written before the setting: linked unchanged
        older = [cell(side, UNCHANGED) for side in speed_stage1.SIDES]
        self.assertEqual(speed_stage1.compare(older, A, B, ["script_bench"], [])["link_layout"], ["unchanged"])
        against = [cell("base", UNCHANGED), cell("head", UNCHANGED, link_layout="system-linker"), cell("again", UNCHANGED)]
        self.assertEqual(
            speed_stage1.compare(against, A, B, ["script_bench"], [])["refused"],
            ["the cells were linked under more than one link layout: system-linker (the system linker), unchanged (the build's own layout)"],
        )
        self.assertIsNone(speed_stage1.layout_heading(speed_stage1.compare([], A, B, [], [])))

    def test_compare_prints_the_layout_beside_its_heading(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            cells = Path(folder) / "cells"
            cells.mkdir()
            for side in speed_stage1.SIDES:
                (cells / f"script_bench-{side}.json").write_text(json.dumps(cell(side, UNCHANGED, codegen_units=1, link_layout="system-linker")), encoding="utf-8")
            argv = ["compare", "--cells", str(cells), "--base", A, "--head", B, "--benches", '["script_bench"]', "--output", str(Path(folder) / "stage1.json")]
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(speed_stage1.main(argv), 0)
            lines = out.getvalue().splitlines()
            self.assertEqual(lines[:2], ["Built with the bench profile's codegen units set to 1 on every side.", "Linked with the link layout system-linker (the system linker) on every side."])

    def test_the_workflow_offers_the_script_s_settings_and_hands_measure_its_input(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        block = workflow.split("      link_layout:\n", 1)[1].split("\n\n", 1)[0].splitlines()
        self.assertIn("        type: choice", block)
        self.assertIn(f"        default: {speed_stage1.DEFAULT_LINK_LAYOUT}", block)
        options = [line.strip()[2:] for line in block if line.startswith("          - ")]
        self.assertEqual(options, list(speed_stage1.LINK_LAYOUTS))
        self.assertIn("      LINK_LAYOUT: ${{ inputs.link_layout }}\n", workflow)
        self.assertIn('--link-layout "$LINK_LAYOUT"', workflow)


FLAGGED_MANIFEST = MANIFEST + """
[features]
default = ["primitives"]
primitives = []
script = ["primitives"]
wallet = ["script"]
a8-sample = ["script"]
"""
FLAG = "a8-sample"


class EngineBehindItsFlag(unittest.TestCase):
    """#1519: the inputs `base_features` and `head_features` build each side with the features it
    names beside `FEATURES`, a default dispatch planning and building as before, and a run whose
    two sides were built with different features read as a record of rows that judges no entry."""

    def plan(self, *extra: str, manifest: str = FLAGGED_MANIFEST) -> tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "Cargo.toml").write_text(manifest, encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), mock.patch.object(sys, "stderr", err):
                code = speed_stage1.main(["benches", "--tree", folder, "--only=", *extra])
        return code, out.getvalue(), err.getvalue()

    def test_a_default_dispatch_plans_the_same_jobs_byte_for_byte_1519(self) -> None:
        # the plan's four outputs before #1519, whole, then the two sides' features, each the
        # build of every run before them; the workflow's default inputs, every one sent
        before = (
            'matrix={"bench":["hash_bench","beef_stream","merkle_path"]}\n'
            'benches=["hash_bench","beef_stream","merkle_path"]\n'
            "not_run=[]\n"
            "count=3\n"
        )
        for manifest in (MANIFEST, FLAGGED_MANIFEST):
            for extra in ((), ("--base-features=", "--head-features=", "--narrow=false")):
                code, out, err = self.plan(*extra, manifest=manifest)
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(out, before + "features_base=wallet\nfeatures_head=wallet\n")
        self.assertEqual(speed_stage1.FEATURES, "wallet")
        self.assertEqual(speed_stage1.side_features("", FLAGGED_MANIFEST), speed_stage1.FEATURES)

    def built(self, *features: str) -> list[str]:
        """The command `build` runs, with a stand-in for cargo that reports one executable."""
        artifact = {"reason": "compiler-artifact", "target": {"name": "numbers", "kind": ["bench"]}, "executable": "/x/numbers"}
        done = subprocess.CompletedProcess([], 0, stdout=json.dumps(artifact) + "\n")
        with mock.patch.object(speed_stage1.subprocess, "run", return_value=done) as run:
            self.assertEqual(speed_stage1.build(Path("."), "numbers", 1, "system-linker", *features), Path("/x/numbers"))
        return list(run.call_args.args[0])

    def test_the_build_takes_the_side_s_features_and_wallet_alone_by_default_1519(self) -> None:
        self.assertEqual(self.built(), ["cargo", "bench", "--no-run", "--features", "wallet", "--bench", "numbers", "--message-format=json-render-diagnostics"])
        self.assertEqual(self.built("wallet,a8-sample")[3:5], ["--features", "wallet,a8-sample"])
        # `measure`'s own default is the same build
        args = mock.Mock()
        with mock.patch.object(speed_stage1, "cmd_measure", args):
            speed_stage1.main(["measure", "--tree", ".", "--bench", "numbers", "--side", "base", "--sha", A, "--output", "cell.json"])
        self.assertEqual(args.call_args.args[0].features, "wallet")

    def test_a_side_s_features_reach_that_side_alone_1519(self) -> None:
        code, out, _ = self.plan(f"--head-features={FLAG}")
        self.assertEqual(code, 0)
        self.assertTrue(out.endswith("features_base=wallet\nfeatures_head=wallet,a8-sample\n"), out)
        code, out, _ = self.plan(f"--base-features={FLAG}")
        self.assertTrue(out.endswith("features_base=wallet,a8-sample\nfeatures_head=wallet\n"), out)
        # each name once, `wallet` named again not doubled, any separator the input may hold
        self.assertEqual(speed_stage1.side_features(f" {FLAG} ; wallet,{FLAG}", FLAGGED_MANIFEST), "wallet,a8-sample")
        # the workflow hands B's set to B alone, A's to A and A', and the set to the build
        workflow = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(
            "FEATURES: ${{ matrix.side == 'head' && needs.plan.outputs.features_head || needs.plan.outputs.features_base }}",
            workflow,
        )
        self.assertIn('--features "$FEATURES"', workflow)
        self.assertIn('--base-features="$BASE_FEATURES" --head-features="$HEAD_FEATURES" --narrow="$NARROWED"', workflow)

    def test_a_feature_the_manifest_does_not_declare_is_refused_1519(self) -> None:
        for flag in ("--head-features=a8-number", "--base-features=a8-sample,nope"):
            code, out, err = self.plan(flag)
            self.assertEqual((code, out), (1, ""))
            self.assertIn("names no feature of the manifest", err)
        with self.assertRaises(ValueError):
            speed_stage1.side_features(FLAG, MANIFEST)

    def test_the_narrowing_with_another_feature_is_refused_1519(self) -> None:
        code, out, err = self.plan(f"--head-features={FLAG}", "--narrow=true")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("::error::narrow reads the build with the features `wallet` alone", err)
        code, _, _ = self.plan("--narrow=true")
        self.assertEqual(code, 0)

    def narrowing(self, only: str, narrow: str) -> tuple[str, str]:
        """The plan step's own lines, from `NARROWED=false` to the end of its narrowing, run under
        bash with a stand-in for `affected`: the benches and the narrowing the script is handed."""
        lines = [line.strip() for line in WORKFLOW.read_text(encoding="utf-8").splitlines()]
        opening = lines.index("NARROWED=false")
        closing = lines.index("fi", opening)
        shell = "python3() { echo hash_bench; }\n" + "\n".join(lines[opening : closing + 1]) + '\nprintf "%s\\n%s" "$ONLY" "$NARROWED"'
        ran = subprocess.run(
            ["bash", "-c", "set -euo pipefail\n" + shell],
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "ONLY": only, "NARROW": narrow, "BASE": A, "HEAD": B, "GITHUB_STEP_SUMMARY": os.devnull},
            check=True,
            capture_output=True,
            text=True,
        )
        planned_only, narrowed = ran.stdout.split("\n")[-2:]
        return planned_only, narrowed

    def test_named_benches_with_a_feature_are_planned_whatever_narrow_says_1519(self) -> None:
        # benches named by hand use no narrowing, so `narrow` set beside them refuses nothing
        for narrow in ("true", "false"):
            only, narrowed = self.narrowing("beef_stream", narrow)
            self.assertEqual((only, narrowed), ("beef_stream", "false"), narrow)
            code, out, err = self.plan(f"--only={only}", f"--head-features={FLAG}", f"--narrow={narrowed}")
            self.assertEqual((code, err), (0, ""))
            self.assertTrue(out.startswith('matrix={"bench":["beef_stream"]}\n'), out)
            self.assertTrue(out.endswith("features_base=wallet\nfeatures_head=wallet,a8-sample\n"), out)
        # the narrowing the run uses, with a feature named, is refused in its words
        only, narrowed = self.narrowing("", "true")
        self.assertEqual((only, narrowed), ("hash_bench", "true"))
        code, out, err = self.plan(f"--only={only}", f"--head-features={FLAG}", f"--narrow={narrowed}")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("::error::narrow reads the build with the features `wallet` alone: name the benches of a run with other features", err)
        # neither benches nor the narrowing: every bench, planned
        self.assertEqual(self.narrowing("", "false"), ("", "false"))

    def test_measure_builds_a_side_with_its_features_and_records_them_1519(self) -> None:
        for side, features in (("head", "wallet,a8-sample"), ("base", "wallet")):
            with self.subTest(side=side), tempfile.TemporaryDirectory() as folder:
                tree = Path(folder)
                (tree / "Cargo.toml").write_text('[package]\nname = "x"\n\n[[bench]]\nname = "script_bench"\n', encoding="utf-8")
                exe = tree / "script_bench"
                exe.write_text("#!/bin/sh\n", encoding="utf-8")
                exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
                output = tree / "cell.json"
                argv = ["measure", "--tree", str(tree), "--bench", "script_bench", "--side", side, "--sha", B if side == "head" else A]
                argv += ["--features", features, "--scratch", str(tree / "scratch"), "--output", str(output)]
                with (
                    mock.patch.object(speed_stage1, "build", return_value=exe) as build,
                    mock.patch.object(speed_stage1, "build_shim"),
                    mock.patch.object(speed_stage1, "version", side_effect=lambda command: f"{command[0]} 1"),
                    redirect_stdout(io.StringIO()),
                ):
                    self.assertEqual(speed_stage1.main(argv), 0)
                build.assert_called_once_with(tree, "script_bench", 1, speed_stage1.DEFAULT_LINK_LAYOUT, features)
                self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["features"], features)

    def compared(self, base: str | None, head: str | None, again: str | None) -> dict:
        found = []
        for side, features in (("base", base), ("head", head), ("again", again)):
            found.append(cell(side, UNCHANGED, **({} if features is None else {"features": features})))
        return speed_stage1.compare(found, A, B, ["script_bench"], [])

    def test_a_run_with_different_features_a_side_is_a_record_judging_no_entry_1519(self) -> None:
        result = self.compared("wallet", "wallet,a8-sample", "wallet")
        self.assertEqual(result["refused"], [])
        self.assertTrue(result["record_only"])
        self.assertEqual(result["verdict"], "record")
        self.assertEqual(result["features"], {"base": ["wallet"], "head": ["wallet,a8-sample"], "again": ["wallet"]})
        record = speed_stage1.RECORD_ONLY.format(base="wallet", head="wallet,a8-sample")
        self.assertEqual(speed_stage1.verdict_lines(result)[-1], record)
        with tempfile.TemporaryDirectory() as folder:
            cells = Path(folder) / "cells"
            cells.mkdir()
            for side, features in (("base", "wallet"), ("head", "wallet,a8-sample"), ("again", "wallet")):
                (cells / f"{side}.json").write_text(json.dumps(cell(side, UNCHANGED, features=features)), encoding="utf-8")
            output = Path(folder) / "stage1.json"
            out = io.StringIO()
            with redirect_stdout(out):
                # the record is the run's purpose: the comparison is green
                self.assertEqual(speed_stage1.main(["compare", "--cells", str(cells), "--base", A, "--head", B, "--benches", '["script_bench"]', "--output", str(output)]), 0)
            self.assertIn(record, out.getvalue())
            out = io.StringIO()
            with redirect_stdout(out):
                # and it judges no entry, so its verdict is the record's alone, green
                self.assertEqual(speed_stage1.main(["verdict", str(output)]), 0)
            self.assertEqual(out.getvalue().splitlines()[0], "VERDICT: RECORD ONLY")
            self.assertIn(record, out.getvalue())

    def test_the_same_features_on_both_sides_are_read_as_any_run_1519(self) -> None:
        for features in ((None, None, None), ("wallet", "wallet", "wallet"), (None, "wallet", "wallet"), ("wallet,a8-sample",) * 3):
            result = self.compared(*features)
            self.assertEqual((result["refused"], result["verdict"], result["record_only"]), ([], "read", False), features)
            self.assertNotIn("RECORD ONLY", "\n".join(speed_stage1.verdict_lines(result)))

    def test_an_a_prime_built_with_other_features_than_a_is_refused_1519(self) -> None:
        result = self.compared("wallet", "wallet", "wallet,a8-sample")
        self.assertEqual(result["verdict"], "refused")
        self.assertIn("A' was built with the features ['wallet,a8-sample'], not A's ['wallet']", result["refused"])
        # two sets on one side, of two benches' cells
        found = [cell(side, UNCHANGED, features="wallet") for side in speed_stage1.SIDES]
        found += [cell("head", {"other": counts(1, 1, 1)}, bench="hash_bench", features="wallet,a8-sample")]
        found += [cell(side, {"other": counts(1, 1, 1)}, bench="hash_bench", features="wallet") for side in ("base", "again")]
        result = speed_stage1.compare(found, A, B, ["script_bench", "hash_bench"], [])
        self.assertIn("the cells of head were built with more than one feature set: ['wallet', 'wallet,a8-sample']", result["refused"])


if __name__ == "__main__":
    unittest.main()

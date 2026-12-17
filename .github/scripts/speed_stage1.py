#!/usr/bin/env python3
"""The counts of every bench row on a speed change's two commits (#1345).

The counts are the speed loop's judge (`docs/SPEED-LOOP.md`, "The rule"; #1348), and no timing
is: `.github/workflows/speed-stage1.yml` reads, on a hosted runner and for both commits, A (`base`) and B (`head`), two counts of every bench row that a machine's load does
not move:

- `instructions`: the instructions retired inside the row's timed routine, by `valgrind
  --tool=callgrind`, collection toggled on and off at Criterion's `Bencher::iter*` (the
  routine and what it calls; the bench's setup outside that frame and the process's start
  are not counted);
- `blocks` and `bytes`: the heap blocks and bytes allocated inside the same frame, by
  `valgrind --tool=dhat`, each allocation counted when a frame of its stack is a
  `Bencher::iter*`.

A row whose callgrind count is zero is refused with a diagnostic (`row_diagnostic`: the
binary's symbols of Criterion's frame, what a run collecting everything saw, and `binary_report`:
the binary's ELF header, program headers and sections, the linker its `.comment` names, its
function symbols against the functions the tool named under it, the tool's own trace of reading
its symbols and, for the costliest functions the tool named by an address alone, the symbol the
file's table gives). `measure --diagnose true` (the workflow's input `diagnose`, off by default)
prints the same diagnostic once, for the bench's opening row, on a row that counts, and changes
no count.

A row timed through `iter_batched` or `iter_batched_ref` counts its setup too: Criterion 0.5
calls the bench's setup closure, and drops the routine's output (and under `iter_batched_ref`
its input), inside that frame, and no frame of Criterion's own stands around the setup for a
toggle to leave out. Such a row's counts are its setup's and its routine's together; the cell
and `stage1.json` name it under `setup_counted` (a row whose callgrind or DHAT output names a
`Bencher::iter_batched*` frame). Its counts still compare A with B, as both commits run the
same setup unless the change reaches it.

Each row runs alone, once a process: the bench binary in Criterion's test mode (`--bench
--test --exact <id>`), which runs the routine once, under each tool, `--repeats` times. The
script that runs the tools and the one that compares are this file, always the dispatched
commit's copy: a commit under test is a tree measured, never the code that judges it.

Every side is built and counted by one recipe, so that a count moves with the code alone. The
build is the workflow's, the same on every side (one toolchain, one lockfile, one checkout path,
one target directory). The counted process is run with the same arguments, from the same
directory, under an environment the script writes whole (`counted_env`: a fixed `PATH`, `HOME`
and locale, and the bench's own variables, `FORWARDED_ENV`, nothing of the runner's), with the
kernel's address-space randomization off (`setarch -R`) and with a fixed entropy stream: a
library (`ENTROPY_SHIM`, built by the script on the runner) is preloaded that answers every
`getrandom` and `getentropy` call with the same bytes in the same order, so a bench that draws a
key, a nonce or a hasher's seed draws the same ones on every side. Both the standard library
and the `getrandom` crate find that function by the dynamic linker's lookup, which the preloaded
library answers first. Without it a row whose routine reads a key drawn by its process counted
one of a few values each run, and two sides could each read one value twice and differ.

Beside A and B the workflow counts A a second time, A' (`again`): the same commit built and
counted by the same recipe on a runner of its own. A count that A and A' read differently is
not exact for that row on this run, whatever the cause.

What the comparison says of a row, for each of its three counts: `same` when every run of A, of
A' and of B read one value; `moved` when each side's runs read one value, A and A' read the same
one and B's differs; `unstable` when a side's own runs disagree or A and A' disagree (the count
is not exact for that row on this run: it is named apart with every reading and never read as
moved or same). A row is unstable when any of its counts is, and else moved when any of its
counts is. A claimed row that is unstable is a
row the run cannot judge, and the run says so of it by name.

A row that B alone holds is new and a row that A and A' alone hold is removed (`docs/SPEED-LOOP.md`,
case (a); `RELEASING.md` step 4): neither is compared, each is named (`NEW <row>`, `REMOVED
<row>`, and in `stage1.json` under `new` and `removed`), and neither is a refusal, so `compare` exits 0
on a run whose only finding is such rows. A row is so named only where every cell of its bench was
found, one a side: a row that one read of a side holds and the other does not (A without A', or
A' without A) is a missing cell, not a new row, and is refused, as is a row id that two benches
of one side both read, a bench whose cell is missing, doubled or read at another commit (A' at
A's), and cells read with another toolchain, another valgrind or another recipe: the run is then
red and `stage1.json` names why. A claimed row that is new or removed cannot be compared, and the
run says so of it by name, and the run's verdict is then `UNJUDGED`. A moved row is information
to `compare`, which exits by its refusals alone; the run's verdict (`verdict`) is red for a
`SLOWER` row or a claimed row not `FASTER`, and the workflow gates nothing.

    python3 -B .github/scripts/speed_stage1.py benches --tree <B's tree> [--only '<bench>; <bench>']
    python3 -B .github/scripts/speed_stage1.py measure --tree <tree> --bench <name>
        --side <base|head|again> --sha <sha> --output <cell.json> [--repeats N]
        [--codegen-units N] [--link-layout system-linker|unchanged]
    python3 -B .github/scripts/speed_stage1.py compare --cells <dir> --base <sha> --head <sha>
        --benches <json list> --output <stage1.json> [--rows '<id>; <id>'] [--not-run <json list>]

`benches` prints the workflow's outputs (`key=value`, one a line): the bench matrix read from the
tree's manifest, less the benches `EXCLUDED` names with their reasons, and, when `--only` (the
workflow's `benches` input) names bench targets, those alone, the others printed as `not_run`; a
name that is no bench target the stage reads is refused, exit 1, naming the targets that exist.
`measure` builds one bench of the tree, lists its rows and runs each under both tools, writing
one cell. `compare` reads every cell of the planned benches, writes `stage1.json` (the benches
left out under `not_run`, the new and removed rows under `new` and `removed`, the claimed rows
of those under `claimed_one_side`, the claimed rows no counted bench holds under
`claimed_not_read`) and exits 1 naming each refusal, 0 otherwise. A bench target that B's
manifest no longer declares is not counted at all (the plan reads B's manifest), so none of its
rows is named: its rows are the removed list, named by the reader from A's run or A's bench list.

    python3 -B .github/scripts/speed_stage1.py affected [--repo <clone>] <base> <head>
    python3 -B .github/scripts/speed_stage1.py verdict <stage1.json>

`affected` names the bench targets a change can reach, from the map of `benches/README.md` ("Which
benches reach which modules") as it stands at `<head>`, read through git and never copied here,
and prints the list the workflow's `benches` input takes: the targets separated by `; `, in the
order of `<head>`'s manifest, less the ones `EXCLUDED` holds; `none` when the change touches no
measured code, or only code that excluded targets alone reach, or only code of the modules the
map's sentence `No target reaches ...` names (`unreached_modules`); `every target` when it touches
a subtree of `src/` the map's table does not name and that sentence does not name either
(`src/util/`, `src/error.rs`, `src/lib.rs`, a module the section does not mention), as the map
cannot place it. A target whose row of the map names paths below a subtree and no subtree
(`bench_paths`: `numbers_mib`, the six number rows at 1 MiB, whose counts take a hosted runner
half an hour a side) is named for a change to measured code under those paths or to its own
sources, and for no other change: a change the map cannot place prints every other target by
name in place of `every target`. A run with no `benches` input counts it with every other
target (`selected_benches`), so a release's whole run reads its rows. Outside `src/`:

- a change to an input of every build (`BUILD_INPUTS`: the manifest, the lock file, the build
  script, the toolchain file, cargo's configuration file `.cargo/config.toml` or `.cargo/config`)
  reaches every target but one whose row names paths (`bench_paths`); the equivalent-mutants
  record under `.cargo/` (`mutants.toml`, `mutants.d/`), which no build reads, reaches none;
- a change to a file a bench target's build reads (its root, `benches/<name>.rs` or the manifest's
  `path`, and every module file the root declares, to every depth: `benches/support/`,
  `benches/wire_codec/`, a file under `tests/` a `#[path]` names), read at both commits, reaches
  the targets that read it;
- a change to a file a bench target reads when it runs, as the map's third column lists it for
  that target (`bench_reads`: the file, or a file under a folder written with its `/`, read at
  both commits: `tests/fixtures/wire/`, the recordings `wire_codec` decodes), reaches that target;
- any other file under `benches/` but a document and `BENCH_RECORDS` reaches every target but
  one whose row names paths (`bench_paths`), as the script cannot tell which target reads it; any
  other path outside `src/` reaches none.

The script's tests hold the third column to the sources (`unlisted_reads`): a path of the tree a
bench target's source names in a string literal (a `CARGO_MANIFEST_DIR` join, an `include_str!`
or `include_bytes!`, a path it opens) that the column does not list for it is refused.

Measured code is a path under `src/` that the counts' build compiles, by these rules, each read
from the sources and the manifest at both commits and from no list:

- a document under `src/` (a `.md` file) is not; any other file under `src/` is (a word list a
  module reads with `include_str!` among them);
- a file the counts' build compiles out is not: a file holding an inner `cfg` that build makes
  false (`#![cfg(test)]`), a file a declaration under such a `cfg` names (`#[cfg(test)]
  #[path = "x_tests.rs"] mod x_tests;`, `#[cfg(feature = "a8-numbers")] mod number;`, or by the
  module's default path), and every file such a file declares, to every depth; a file is out
  only when every declaration of it is, so one a measured file also declares under no such
  `cfg` is measured. A `cfg` is false in that build when `cfg_holds` says so: `test`; `feature =
  "f"` for a feature the counts do not turn on (`counted_features`: `FEATURES`, `default`, and
  every feature those name in the manifest's `[features]`); `all`, `any` and `not` over those.
  A `cfg` it cannot decide (a target, a predicate written over several lines) is read as true;
- inside a file that is measured, a hunk is not measured when every line it adds or removes is
  blank or a comment (`//`, `///`, `//!`), or lies inside an item or a statement under such a
  `cfg` on the side it is on (`uncounted_lines`: an inline `#[cfg(test)] mod name { .. }`, a
  function, a `let` under `#[cfg(feature = "a8-numbers")]`), the `cfg` line apart (adding or
  removing that line is measured); any other line is measured, a block comment among them; a
  mode change of a measured file is measured.

Five doubts the scan does not see: a `cfg` line inside a macro's body, which is read as the
attribute of the item under it, a line of a multi-line string literal that is blank or opens
with `//` is read as a comment, a block comment is read to its first `*/` (a nested one ends
early), a bench that reads a file of the tree through a path built at run time from data or
read from a variable of the environment, which no literal of its source names, and an
`include_str!` or `include_bytes!` whose relative literal stands on a line after the macro's,
which is read from the repository's root. A path a format literal builds with a placeholder
(`format!("tests/fixtures/{name}.json")`) names no path whole, so the scan matches none.

A deleted file is judged by `<base>`'s text and an added one by `<head>`'s; a rename is read as
the deletion and the addition. Every other doubt reads as measured, so the list is a bound but for
those five and for a target whose row names paths, whose bound is those paths: a target it
leaves out cannot move.

`verdict` reads a `stage1.json` and prints the run's verdict line first (`VERDICT: ...`,
`run_verdict`; `docs/SPEED-LOOP.md`, "The run's verdict"), then one line, `rows <n> moved <n>
faster <n> slower <n> new <n> removed <n>`, then `SLOWER <row>: ...` for each slower row,
`NOT EXACT <row>` for each row the run could not judge, `NO TARGET COUNTED: ...` when the run counted no bench target and
`REFUSED <reason>` for each refusal, by the rule of `docs/SPEED-LOOP.md` ("Each row's reading", the one
form of it in code is `row_reading`): a row is slower when its instructions rise by more than
`SLOWER_PERCENT` percent and by more than `SLOWER_INSTRUCTIONS`, or its heap blocks or bytes rise
at all; faster when it is not slower and its instructions fall by both bounds or its heap blocks
or bytes fall; level otherwise. Rows whose counts are not exact on the run are read by neither.
A run that compared no row reads `NO ROW READ (<why>)` (`no_row_reason`), never `LEVEL`.
It exits 0 for `KEEP`, `LEVEL` and `RECORD ONLY` and 1 for every other verdict, a `stage1.json`
it cannot read included.
`compare` prints the same line (and the `NO TARGET COUNTED` line) after its summary.

`measure --codegen-units <n>` builds the bench with the bench profile's codegen units set to `n`
(`CARGO_PROFILE_BENCH_CODEGEN_UNITS`, which overrides the manifest's profile on both sides alike),
`DEFAULT_CODEGEN_UNITS` (one unit) when the option is not given; empty keeps the build as each
commit's manifest sets it. The workflow's input names that build by the word `manifest`, since a
dispatch that sends the input empty is given its default, and hands `measure` the empty setting
for the word. The cell records the setting, `compare` refuses cells built with two settings,
naming them, and its heading says which build was counted, or that no cell was read.

`measure --link-layout <setting>` sets how the counted bench build is linked, the same on every
side (`LINK_LAYOUTS`, passed to cargo through `RUSTFLAGS` for that one build, after any flags the
job's environment already gives): `system-linker`, the default, links with the system's linker in
place of the toolchain's bundled one (`-C linker-features=-lld`); `unchanged` passes nothing, the
build's own layout. Hosted runs of 2026-12-10 under one codegen unit show callgrind reading none
of a bench binary's symbols (every function of it named by an address, its trace of reading
symbols holding no line for it) in each build of the toolchain's linker whose two writable load
segments meet, the first ending where the second begins in address and, to its page, in file
offset, and reading the binary whole where the second begins inside a page or where the binary
has one writable segment, as every build of the system linker on those runs has. So under
`unchanged` a side is read or not by how its own build happens to be laid out: of two such runs,
one read the head alone and the other no side. Why the tool
leaves such a binary unread is not shown here. The setting acts on the link alone, which takes
the same object files and places them. The cell records the setting (a cell that names none was
linked unchanged), `compare` refuses cells of two settings, naming them, and prints which layout
was counted beside its heading.

An engine behind its flag (#1519; `docs/SPEED-LOOP.md`, "The large sizes of an engine behind its
flag"). `benches --base-features <f>,<f> --head-features <f>,<f>` names the
features each side is built with beside `FEATURES` (`side_features`: each a feature of B's
manifest, else refused; none named, `FEATURES` alone, the build of every run before them), and
prints them as `features_base` and `features_head`; `--narrow true`, the narrowing the run uses
(the workflow's `NARROWED`: never when the benches are named by hand), with any other feature is
refused, as `affected` reads the build with `FEATURES` alone. `measure --features` builds with
the side's set and records it in the cell. `compare` refuses cells of one side built with two
sets and an A' built with other features than A's; a run whose A and B were built with
different features compares two builds of the code, not a change, so `stage1.json` names it
`record_only` with the verdict `record`, `compare` and `verdict` print `RECORD ONLY` with both
sets, and the run's verdict is `VERDICT: RECORD ONLY`, green (`verdict` exits 0): such a run
records rows and judges no entry.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tomllib
from typing import Any, Callable

# The modules beside this file are found in its own folder, searched ahead of every other,
# also under `python3 -I`, which leaves a script's folder off the import path. That folder is
# trusted: it is the checkout this script was fetched in and run from, never a tree it is
# pointed at to read or measure.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cli_paths  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
# A, B and A' (`again`: A built and counted a second time by the same recipe).
SIDES = ("base", "head", "again")
METRICS = ("instructions", "blocks", "bytes")

# The benches of the manifest this stage reads no row of, each with its reason.
EXCLUDED = {
    "beef_stream_memory": "times nothing: it prints the reader's memory line under its own dhat allocator",
    "numbers_large": "operands to 16 MiB, which a hosted runner does not measure (benches/README.md)",
    "wallet_http": "needs the `http` feature and times a loopback socket, outside the comparison",
}

# The features the bench tool measures with (`tools/bench-compare`), and every side's build
# with no other feature named for it (`side_features`).
FEATURES = "wallet"

# The line `verdict` and `compare` print for a run whose sides were built with different
# features: a record of rows, which judges no entry (#1519).
RECORD_ONLY = "RECORD ONLY: A is built with the features `{base}` and B with `{head}`, so this run records rows and judges no entry"

# The two words `affected` prints beside a list of targets, which `benches --only` reads too.
EVERY_TARGET = "every target"
NO_TARGET = "none"

# The section of `benches/README.md` that maps each bench target to the subtrees of `src/` it can
# reach (#1348; held to the tree by `tests/arch_speed_stage1_1345.rs`).
MAP_HEADING = "## Which benches reach which modules (#1348)"

# The inputs of every bench target's build outside `src/`: a change to one reaches every target
# but one whose row of the map names paths (`affected`, `bench_paths`). Under `.cargo/` cargo reads its configuration file alone, `config.toml` or the
# older `config`; the rest of that folder is the equivalent-mutants record (`mutants.toml` and
# `mutants.d/`), read by cargo-mutants and `mutants_entries.py`, never by a build.
BUILD_INPUTS = (
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    "rust-toolchain",
    "rust-toolchain.toml",
    ".cargo/config.toml",
    ".cargo/config",
)

# The sentence of the map's section that names the modules no bench target reaches
# (`unreached_modules`): the names written in backticks after it, up to its first `(` or `:`.
UNREACHED_OPENING = "No target reaches "

# The files under `benches/` that no bench build reads: the scoreboard's record, read by
# `tools/bench-compare` alone. Any other file there that no target declares reaches every target
# but one whose row of the map names paths.
BENCH_RECORDS = {"benches/baseline.json"}

# A string literal of a bench source that may name a path of the tree, and the macros whose
# literal path is read from the source's own folder (`tree_reads`).
PATH_LITERAL = re.compile(r'"(/?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]*)*)"')
INCLUDE_MACRO = re.compile(r"\binclude_(?:str|bytes)!\s*\(")
MANIFEST_DIR = re.compile(r"\bCARGO_MANIFEST_DIR\b")

# The rule of `docs/SPEED-LOOP.md`, "Each row's reading": instructions move a row only past both
# bounds; a heap count moves it by any difference (`row_reading`).
SLOWER_PERCENT = 1
SLOWER_INSTRUCTIONS = 50

# The line `verdict` and `compare` print for a run that counted no bench target, so that its
# `rows 0` is never read as a clean pass.
NO_TARGET_COUNTED = "NO TARGET COUNTED: this run counted no bench target, so it judged no row and says nothing of speed"

# The run's verdict when it compared no row on A, B and A' (`run_verdict`): red, never `LEVEL`,
# with the reason the record can give (`no_row_reason`).
NO_ROW_READ = "VERDICT: NO ROW READ ({why})"

# The environment variable that sets the bench profile's codegen units for one build.
CODEGEN_UNITS_ENV = "CARGO_PROFILE_BENCH_CODEGEN_UNITS"
# The codegen units a count is built with when no other number is asked for, the workflow's
# default too: under one unit a row's count does not move with how the compiler splits the crate.
DEFAULT_CODEGEN_UNITS = "1"

# How the counted bench build is linked (`--link-layout`): each setting's flags for rustc, the
# same on every side, and the words the comparison prints for it. Each acts on the link alone.
LINK_LAYOUTS: dict[str, tuple[list[str], str]] = {
    "system-linker": (["-C", "linker-features=-lld"], "the system linker"),
    "unchanged": ([], "the build's own layout"),
}
# The layout a count is linked with when no other is asked for, the workflow's default too: the
# setting every side of the hosted runs of 2026-12-10 counted under (`benches/README.md`).
DEFAULT_LINK_LAYOUT = "system-linker"
# What a cell that names no layout was linked with: a cell of a script before the setting.
UNNAMED_LINK_LAYOUT = "unchanged"

# The frames of Criterion's timed routine: `Bencher::iter`, `iter_custom`, `iter_batched` and
# `iter_batched_ref` (and their `AsyncBencher` forms), each `#[inline(never)]` in Criterion 0.5.
# `iter_with_setup`, `iter_with_large_drop` and `iter_with_large_setup` match the pattern too
# and call `iter_batched`, so a nested toggle would switch collection off inside it; no bench
# of the tree uses them.
TOGGLE = "*criterion::bencher::*Bencher*::iter*"
ROUTINE_FRAME = re.compile(r"criterion::bencher::(?:Async)?Bencher\b.*::iter")
# The symbols of that frame in a binary's `nm` listing, as the diagnostic names them.
ROUTINE_SYMBOL = re.compile(r"Bencher.*iter")
# The batched forms, whose frame holds the bench's setup beside the routine.
BATCHED_FRAME = re.compile(r"criterion::bencher::(?:Async)?Bencher\b.*::iter_batched")

# One row's run under one tool may take this long (seconds) before the row is refused.
ROW_TIMEOUT = 1800

# The counted process's environment: these fixed values, and the bench's own variables taken
# from the job's environment (the same paths on every side), nothing else of the runner's.
FIXED_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C"}
FORWARDED_ENV = ("BSV_BENCH_ARTIFACT_DIR", "BSV_SCRIPT_CORPUS", "CARGO_TARGET_DIR")

# The counted process's entropy: one stream (splitmix64 from a fixed seed), the same bytes in the
# same order on every side, answering the two functions the standard library and the
# `getrandom` crate find by the dynamic linker's lookup. The stream is one per process: draws
# from several threads take it in the scheduler's order, which A against A' names unstable.
ENTROPY_SHIM = r"""
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

static uint64_t speed_stage1_state = 0x5eed5eed5eed5eedULL;

static uint64_t speed_stage1_next(void) {
    uint64_t z = __atomic_add_fetch(&speed_stage1_state, 0x9e3779b97f4a7c15ULL, __ATOMIC_SEQ_CST);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void speed_stage1_fill(unsigned char *buf, size_t len) {
    while (len > 0) {
        uint64_t value = speed_stage1_next();
        for (int i = 0; i < 8 && len > 0; i++, len--) {
            *buf++ = (unsigned char)value;
            value >>= 8;
        }
    }
}

ssize_t getrandom(void *buf, size_t len, unsigned int flags) {
    (void)flags;
    speed_stage1_fill((unsigned char *)buf, len);
    return (ssize_t)len;
}

int getentropy(void *buf, size_t len) {
    if (len > 256) {
        errno = EIO;
        return -1;
    }
    speed_stage1_fill((unsigned char *)buf, len);
    return 0;
}
"""


def bench_names(manifest: str) -> list[str]:
    """Every `[[bench]]` name of a manifest, in its order."""
    data = tomllib.loads(manifest)
    return [str(bench["name"]) for bench in data.get("bench", [])]


def chosen_benches(manifest: str) -> list[str]:
    return [name for name in bench_names(manifest) if name not in EXCLUDED]


def split_list(text: str | None) -> list[str]:
    """The entries of a list input, separated by `;` or a line break, each trimmed, the empty
    ones dropped."""
    return [r.strip() for r in re.split(r"[;\n]", text or "") if r.strip()]


def selected_benches(manifest: str, only: str | None) -> tuple[list[str], list[str]]:
    """The benches the run counts and the chosen benches it leaves out, by the `benches` input:
    empty, every chosen bench; else the named ones alone, in the manifest's order. A name that
    is no chosen bench is refused (`ValueError`), in words that name the benches that exist."""
    chosen = chosen_benches(manifest)
    named = split_list(only)
    if not named or named == [EVERY_TARGET]:
        return chosen, []
    if named == [NO_TARGET]:
        return [], chosen
    faults = []
    for name in dict.fromkeys(named):
        if name in EXCLUDED:
            faults.append(f"`{name}` is a bench this stage reads no row of: {EXCLUDED[name]}")
        elif name not in chosen:
            faults.append(f"`{name}` names no bench target of the manifest")
    if faults:
        raise ValueError("; ".join(faults) + ". The bench targets are: " + ", ".join(chosen))
    return [n for n in chosen if n in named], [n for n in chosen if n not in named]


def side_features(extra: str | None, manifest: str) -> str:
    """The features one side is built with: `FEATURES`, then the features the dispatch names for
    that side (separated by commas, semicolons or spaces), each once, in the order named; with
    none named, `FEATURES` alone, the build of every run before #1519. A name that is no feature
    of the manifest's `[features]` table is refused (`ValueError`), naming it."""
    try:
        table = tomllib.loads(manifest).get("features", {})
    except tomllib.TOMLDecodeError as fault:
        raise ValueError(f"the manifest's `[features]` cannot be read: {fault}") from fault
    base = [name for name in FEATURES.split(",") if name]
    named = [name for name in re.split(r"[,;\s]+", extra or "") if name]
    unknown = [name for name in dict.fromkeys(named) if name not in table]
    if unknown:
        raise ValueError(", ".join(f"`{name}`" for name in unknown) + " names no feature of the manifest")
    return ",".join(dict.fromkeys(base + named))


def cmd_benches(args: argparse.Namespace) -> int:
    manifest = (Path(args.tree) / "Cargo.toml").read_text(encoding="utf-8")
    try:
        benches, not_run = selected_benches(manifest, args.only)
    except ValueError as refusal:
        print(f"::error::the benches input is refused: {refusal}", file=sys.stderr)
        return 1
    features = {}
    for side in ("base", "head"):
        try:
            features[side] = side_features(getattr(args, f"{side}_features"), manifest)
        except ValueError as refusal:
            print(f"::error::the {side}_features input is refused: {refusal}", file=sys.stderr)
            return 1
    # the narrowing reads which files the build with `FEATURES` compiles, so it cannot place a
    # change for a build with other features
    if args.narrow == "true" and set(features.values()) != {FEATURES}:
        print("::error::narrow reads the build with the features `" + FEATURES + "` alone: name the benches of a run with other features", file=sys.stderr)
        return 1
    print("matrix=" + json.dumps({"bench": benches}, separators=(",", ":")))
    print("benches=" + json.dumps(benches, separators=(",", ":")))
    print("not_run=" + json.dumps(not_run, separators=(",", ":")))
    print(f"count={len(benches)}")
    print(f"features_base={features['base']}")
    print(f"features_head={features['head']}")
    return 0


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, stdout=subprocess.PIPE, text=True).stdout


def ticked(text: str) -> list[str]:
    """The text inside each pair of backticks of `text`."""
    return text.split("`")[1::2]


def as_module(token: str) -> str:
    """A name of the map as a top-level module of `src/`: `src/x/`, `src/x.rs`, `x.rs` or `x`."""
    token = token.removeprefix("src/").removesuffix("/")
    return token.removesuffix(".rs")


def map_rows(readme: str) -> list[list[str]]:
    """The rows of the map's table, each as its cells: the lines of the section `MAP_HEADING` that
    open with "| `", split at `|`. A README without the section is refused (`ValueError`)."""
    readme = readme.replace("\r\n", "\n")
    start = readme.find(MAP_HEADING)
    if start < 0:
        raise ValueError(f"benches/README.md has no section `{MAP_HEADING}`")
    rest = readme[start + len(MAP_HEADING):]
    end = rest.find("\n| bench |")
    section = rest if end < 0 else rest[:end]
    return [line.split("|") for line in section.splitlines() if line.startswith("| `")]


def is_narrow(token: str) -> bool:
    """Whether a name of the map's second column is a path below a top-level subtree of `src/`
    (`src/x/y/`, `src/x/y.rs`, `src/x/y*.rs`), not the subtree itself."""
    return "/" in as_module(token)


def bench_map(readme: str) -> dict[str, list[str]]:
    """The map's table: each bench target with the top-level subtrees of `src/` it can reach, read
    from the rows of the section `MAP_HEADING` (a row opens with "| `"); a path below a subtree
    (`bench_paths`) is read here as the subtree it stands in. A README without the section is
    refused (`ValueError`)."""
    table: dict[str, list[str]] = {}
    for cells in map_rows(readme):
        if len(cells) < 4:
            raise ValueError(f"a row of the map has no two cells: {'|'.join(cells)}")
        subtrees = list(dict.fromkeys(as_module(t).split("/", 1)[0] for t in ticked(cells[2])))
        for target in ticked(cells[1]):
            table[target] = subtrees
    return table


def bench_paths(readme: str) -> dict[str, list[str]]:
    """The bench targets whose row of the map names, in its second column, paths below a top-level
    subtree and nothing else, each with those paths as the row writes them: a folder with its `/`
    (`src/primitives/number/`) or a file, whose name may hold `*` for any run of characters
    (`src/primitives/bignum*.rs`). A change reaches such a target by those paths alone
    (`path_reaches`), never by its subtree, and never by a change `affected` cannot place."""
    paths: dict[str, list[str]] = {}
    for cells in map_rows(readme):
        named = ticked(cells[2]) if len(cells) > 3 else []
        if named and all(is_narrow(token) for token in named):
            for target in ticked(cells[1]):
                paths[target] = named
    return paths


def path_reaches(listed: str, path: str) -> bool:
    """Whether a changed `path` is one a row of the map names (`bench_paths`): a file under a
    listed folder, or a file whose path the listed pattern matches."""
    return path.startswith(listed) if listed.endswith("/") else fnmatch.fnmatchcase(path, listed)


def bench_reads(readme: str) -> dict[str, list[str]]:
    """The map's third column: each bench target with the files and folders of the tree it reads
    when it is built or when it runs, outside its declared modules (a folder ends with `/`). A row
    with no third cell, or an empty one, reads none."""
    reads: dict[str, list[str]] = {}
    for cells in map_rows(readme):
        paths = ticked(cells[3]) if len(cells) > 4 else []
        for target in ticked(cells[1]):
            reads[target] = paths
    return reads


def unreached_modules(readme: str) -> set[str]:
    """The top-level modules of `src/` the map's section says no bench target reaches: the names
    in backticks of its sentence opening `UNREACHED_OPENING`, up to the sentence's first `(` or
    `:`. A section without that sentence names none, so a subtree it does not place is unknown."""
    readme = readme.replace("\r\n", "\n")
    start = readme.find(MAP_HEADING)
    if start < 0:
        raise ValueError(f"benches/README.md has no section `{MAP_HEADING}`")
    rest = readme[start + len(MAP_HEADING):]
    opening = rest.find(UNREACHED_OPENING)
    if opening < 0:
        return set()
    sentence = rest[opening + len(UNREACHED_OPENING):]
    ends = [at for at in (sentence.find("("), sentence.find(":")) if at >= 0]
    sentence = sentence[: min(ends)] if ends else sentence
    return {as_module(token) for token in ticked(sentence)}


def read_reaches(listed: str, path: str) -> bool:
    """Whether a changed `path` is a listed read: the file itself, or a file under a listed folder."""
    return path == listed or (listed.endswith("/") and path.startswith(listed))


def tree_reads(path: str, text: str, exists: Callable[[str], bool]) -> list[str]:
    """The paths of the tree a bench source names in a string literal, each as the tree holds it:
    a literal inside `include_str!` or `include_bytes!` read from the source's folder, any other
    one from the repository's root, the manifest's folder (a `CARGO_MANIFEST_DIR` join, inside an
    `include_str!` or `include_bytes!` too, as cargo resolves it; a path opened); a literal is a
    path when `exists` finds it, a folder written with its `/`. A `#[path]` line is a module
    declaration, not a read (`bench_files`)."""
    out: list[str] = []
    folder = Path(path).parent
    for line in text.splitlines():
        if PATH_ATTRIBUTE.match(line):
            continue
        # Each literal is judged by the nearest macro before it on the line: an
        # `include_str!` after a `CARGO_MANIFEST_DIR` join reads from the source's folder.
        marks = sorted([(m.start(), True) for m in INCLUDE_MACRO.finditer(line)]
                       + [(m.start(), False) for m in MANIFEST_DIR.finditer(line)])
        for found in PATH_LITERAL.finditer(line):
            literal = found.group(1)
            nearest = [included for at, included in marks if at < found.start()]
            if nearest and nearest[-1]:
                name = os.path.normpath(str(folder / literal))
            else:
                name = os.path.normpath(literal.lstrip("/"))
            if name.startswith("..") or not exists(name):
                continue
            out.append(name)
    return out


def unlisted_reads(files: dict[str, set[str]], read: Callable[[str], str | None], exists: Callable[[str], bool],
                   is_folder: Callable[[str], bool], listed: dict[str, list[str]]) -> list[str]:
    """Each path of the tree a bench target's sources name that the map's third column does not
    list for that target (`bench_reads`), one fault a line."""
    faults: list[str] = []
    for name in sorted(files):
        for source in sorted(files[name]):
            text = read(source)
            if text is None:
                continue
            for found in tree_reads(source, text, exists):
                key = found + "/" if is_folder(found) else found
                if not any(read_reaches(entry, key) for entry in listed.get(name, [])):
                    faults.append(f"`{source}` of the bench target `{name}` reads `{key}`, which the map does not list for it")
    return faults


def subtree_of(path: str) -> str:
    """The top-level subtree of `src/` a path under it stands in: `src/x/..` and `src/x.rs` are
    `x`, `src/lib.rs` is `lib`."""
    rest = path.removeprefix("src/")
    return as_module(rest.split("/", 1)[0])


CFG = re.compile(r"^\s*#\[cfg\((.*)\)\]\s*$")
INNER_CFG = re.compile(r"^\s*#!\[cfg\((.*)\)\]\s*$", re.MULTILINE)
CFG_TOKEN = re.compile(r'[A-Za-z_][A-Za-z0-9_]*|"[^"]*"|[(),=]')
ATTRIBUTE = re.compile(r"^\s*#\[")
PATH_ATTRIBUTE = re.compile(r'^\s*#\[path\s*=\s*"([^"]+)"\]\s*$')
MOD_FILE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z0-9_]+)\s*;")


def counted_features(manifest: str | None) -> frozenset[str] | None:
    """The features the counts' build turns on (`cargo bench --features FEATURES`, the default
    features with them): `FEATURES`, `default`, and every feature those name in the manifest's
    `[features]` table, to every depth. `None`, no feature known on or off, where there is no
    manifest to read."""
    if manifest is None:
        return None
    try:
        table = tomllib.loads(manifest).get("features", {})
    except tomllib.TOMLDecodeError:
        return None
    on: set[str] = set()
    todo = [name.strip() for name in FEATURES.split(",") if name.strip()] + ["default"]
    while todo:
        name = todo.pop()
        if name in on:
            continue
        on.add(name)
        # `dep:x`, `x/y` and `x?/y` name a dependency, not a feature of this crate.
        todo += [str(entry) for entry in table.get(name, []) if ":" not in str(entry) and "/" not in str(entry)]
    return frozenset(on)


def cfg_holds(predicate: str, features: frozenset[str] | None) -> bool | None:
    """Whether a `cfg` predicate holds in the counts' build: `test` does not; `feature = "f"` does
    when `f` is one of `features` and does not otherwise; `all`, `any` and `not` as rustc reads
    them over what is known. `None` where the build's answer is not known here: any other
    predicate (a target, `debug_assertions`), a feature where `features` is `None`, a text this
    does not parse."""
    tokens: list[str] = CFG_TOKEN.findall(predicate)
    if "".join(tokens) != re.sub(r"\s+", "", predicate):
        return None
    at = 0

    def one() -> bool | None:
        nonlocal at
        name = tokens[at]
        at += 1
        if at < len(tokens) and tokens[at] == "(":
            at += 1
            parts: list[bool | None] = []
            while tokens[at] != ")":
                parts.append(one())
                if tokens[at] == ",":
                    at += 1
            at += 1
            if name == "all":
                return False if False in parts else None if None in parts else True
            if name == "any":
                return True if True in parts else None if None in parts else False
            if name == "not" and len(parts) == 1:
                return None if parts[0] is None else not parts[0]
            return None
        if at < len(tokens) and tokens[at] == "=":
            value = tokens[at + 1]
            at += 2
            if name == "feature" and features is not None and value.startswith('"'):
                return value.strip('"') in features
            return None
        return False if name == "test" else None

    try:
        holds = one()
    except IndexError:
        return None
    return holds if at == len(tokens) else None


def compiled_out(line: str, features: frozenset[str] | None) -> bool:
    """Whether `line` is a `#[cfg(..)]` attribute the counts' build makes false (`cfg_holds`):
    `#[cfg(test)]`, or `#[cfg(feature = "f")]` for a feature the counts do not turn on. The item
    under it is no part of any counted bench."""
    found = CFG.match(line)
    return found is not None and cfg_holds(found.group(1), features) is False


def declared_modules(path: str, text: str, root: bool = False, features: frozenset[str] | None = None) -> list[tuple[str, bool]]:
    """The module files `path` declares (`mod x;`), each with whether its declaration is under
    a `cfg` the counts' build makes false (`compiled_out`: `#[cfg(test)]`, a feature not among
    `features`), resolved as rustc resolves them: a `#[path]` from the declaring file's folder,
    else `x.rs` or `x/mod.rs` under the folder the declaring file's own modules live in (its own
    folder for a crate's root file, `root`)."""
    folder = Path(path).parent
    own = folder if root or Path(path).name in ("mod.rs", "lib.rs") else folder / Path(path).stem
    lines = text.splitlines()
    out: list[tuple[str, bool]] = []
    for i, line in enumerate(lines):
        found = MOD_FILE.match(line)
        if not found:
            continue
        test = False
        where: str | None = None
        j = i - 1
        while j >= 0 and ATTRIBUTE.match(lines[j]):
            test = test or compiled_out(lines[j], features)
            attr = PATH_ATTRIBUTE.match(lines[j])
            if attr:
                where = attr.group(1)
            j -= 1
        name = found.group(1)
        if where is not None:
            out.append((os.path.normpath(str(folder / where)), test))
        else:
            out.append((str(own / f"{name}.rs"), test))
            out.append((str(own / name / "mod.rs"), test))
    return out


def tree_files(repo: Path, commit: str) -> dict[str, str]:
    """Every `.rs` file under `src/` at `commit`, with its text."""
    names = [n for n in git(repo, "ls-tree", "-r", "--name-only", commit, "--", "src").splitlines() if n.endswith(".rs")]
    if not names:
        return {}
    batch = subprocess.run(
        ["git", "-C", str(repo), "cat-file", "--batch"],
        input="".join(f"{commit}:{n}\n" for n in names).encode("utf-8"),
        check=True,
        stdout=subprocess.PIPE,
    ).stdout
    texts: dict[str, str] = {}
    at = 0
    for name in names:
        header_end = batch.index(b"\n", at)
        size = int(batch[at:header_end].split()[2])
        body = batch[header_end + 1: header_end + 1 + size]
        texts[name] = body.decode("utf-8", errors="replace")
        at = header_end + 1 + size + 1
    return texts


def inner_compiled_out(text: str, features: frozenset[str] | None) -> bool:
    """Whether a file holds an inner `#![cfg(..)]` the counts' build makes false (`#![cfg(test)]`)."""
    return any(cfg_holds(found.group(1), features) is False for found in INNER_CFG.finditer(text))


def uncounted_files(files: dict[str, str], features: frozenset[str] | None = None) -> set[str]:
    """The files of a tree that the counts' build does not compile, by the `mod` declarations
    that lead to each: a file holding an inner `cfg` that build makes false (`#![cfg(test)]`), a
    file a declaration under such a `cfg` names (`#[cfg(test)]`, or `#[cfg(feature = "f")]` for a
    feature not among `features`, `compiled_out`), and each file such a file declares, to every
    depth, less every file a measured file also declares under no such `cfg`."""
    inner = {path for path, text in files.items() if inner_compiled_out(text, features)}
    tests = set(inner)
    declared = {path: declared_modules(path, text, features=features) for path, text in files.items()}
    for path in declared:
        for child, test in declared[path]:
            if test and child in files:
                tests.add(child)
    grown = True
    while grown:
        grown = False
        for path in list(tests):
            for child, _ in declared.get(path, []):
                if child in files and child not in tests:
                    tests.add(child)
                    grown = True
    # A file is out of the build only when every declaration of it is: one a measured file
    # declares under no such `cfg` is measured (a file declared plainly and again by a test
    # oracle, or under one feature and again under its absence), and so is each file it declares
    # plainly in turn. A file holding such an inner `cfg` stays out.
    while True:
        plain = {child for path, decl in declared.items() if path not in tests for child, test in decl if not test}
        drop = {path for path in tests if path in plain and path not in inner}
        if not drop:
            return tests
        tests -= drop


RAW_STRING = re.compile(r'b?r(#*)"')
LITERAL_OPENS = re.compile(r'b?r#*"|b"')
CHAR_LITERAL = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|.)|[^\\'\n])'")


def skip_literal(text: str, at: int) -> int:
    """The index after the string, raw string or char literal that opens at `text[at]`, or `at + 1`
    for a quote that opens none (a lifetime)."""
    raw = RAW_STRING.match(text, at)
    if raw:
        close = '"' + raw.group(1)
        end = text.find(close, raw.end())
        return len(text) if end < 0 else end + len(close)
    if text[at] == '"' or text.startswith('b"', at):
        i = at + (2 if text[at] == "b" else 1)
        while i < len(text):
            if text[i] == "\\":
                i += 2
                continue
            if text[i] == '"':
                return i + 1
            i += 1
        return len(text)
    char = CHAR_LITERAL.match(text, at)
    return char.end() if char else at + 1


# An item that ends at its `;` whatever braces it holds: a `let` statement, a constant, a static,
# a type alias, a `use` (`const fn` is a function, not a constant).
ENDS_AT_SEMICOLON = re.compile(r"\s*(?:pub(?:\([^)]*\))?\s+)?(?:let|static|type|use|const(?!\s+(?:fn|unsafe|async|extern)\b))\b")


def uncounted_lines(text: str, features: frozenset[str] | None = None) -> set[int]:
    """The line numbers (from 1) of each item or statement that stands under a `cfg` the counts'
    build makes false (`compiled_out`: `#[cfg(test)]`, a feature not among `features`): an inline
    `mod name { .. }` block, a function, an `impl`, a `let` statement, a declaration. Its other
    attribute lines and its closing line are included; the `cfg` line itself is not, as adding or
    removing it moves the item into or out of the build.

    The item runs from the line after its attributes to its `;` outside every bracket or, but for
    an item that ends at its `;` alone (`ENDS_AT_SEMICOLON`), to the `}` that closes its opening
    block. An item whose end this cannot tell holds none, so its lines read as compiled: one that
    meets a `,` or a closing bracket outside its own brackets before either (a field, a variant, a
    match arm, a parameter, a type with two generic arguments), and one whose end is not found."""
    lines = text.splitlines(keepends=True)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))
    inside: set[int] = set()
    for i, line in enumerate(lines):
        if not compiled_out(line, features):
            continue
        j = i + 1
        while j < len(lines) and ATTRIBUTE.match(lines[j]):
            j += 1
        if j >= len(lines):
            continue
        at_semicolon = ENDS_AT_SEMICOLON.match(lines[j]) is not None
        depth = 0
        end = None
        k = starts[j]
        while k < len(text):
            c = text[k]
            if text.startswith("//", k):
                nl = text.find("\n", k)
                k = len(text) if nl < 0 else nl
                continue
            if text.startswith("/*", k):
                close = text.find("*/", k + 2)
                k = len(text) if close < 0 else close + 2
                continue
            if c == '"' or c == "'" or LITERAL_OPENS.match(text, k):
                k = skip_literal(text, k)
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
                if depth == 0 and c == "}" and not at_semicolon:
                    end = k
                    break
            elif depth == 0 and c == ";":
                end = k
                break
            elif depth == 0 and c == ",":
                break
            k += 1
        if end is None:
            continue
        last = text.count("\n", 0, end) + 1
        inside.update(range(i + 2, last + 1))
    return inside


def is_comment_or_blank(line: str) -> bool:
    stripped = line.strip()
    return not stripped or stripped.startswith("//")


def changed_lines(repo: Path, base: str, head: str) -> dict[str, tuple[list[tuple[int, str]], list[tuple[int, str]]]]:
    """Each path under `src/` the diff of `base` to `head` changes, with the lines it removes (by
    their number at `base`) and adds (by their number at `head`); renames read as a deletion and an
    addition, and a path with no line (a mode change) is listed with none."""
    out: dict[str, tuple[list[tuple[int, str]], list[tuple[int, str]]]] = {}
    for name in git(repo, "diff", "--no-renames", "--name-only", base, head, "--", "src").splitlines():
        out[name] = ([], [])
    text = git(repo, "diff", "--no-renames", "--no-ext-diff", "--no-color", "-U0", base, head, "--", "src")
    path: str | None = None
    in_hunk = False
    old = new = 0
    for line in text.splitlines():
        if line.startswith("diff --git "):
            in_hunk = False
            names = re.match(r"diff --git a/(.+) b/(.+)$", line)
            path = None
            if names:
                path = names.group(2) if names.group(2) in out else names.group(1)
                out.setdefault(path, ([], []))
        elif line.startswith("@@ "):
            found = re.match(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
            if found:
                in_hunk = True
                old, new = int(found.group(1)), int(found.group(2))
        elif not in_hunk or path is None:
            continue
        elif line.startswith("-"):
            out[path][0].append((old, line[1:]))
            old += 1
        elif line.startswith("+"):
            out[path][1].append((new, line[1:]))
            new += 1
    return out


def measured_paths(repo: Path, base: str, head: str) -> list[str]:
    """The paths of the diff that change measured code (the module's doc: `affected`)."""
    changes = changed_lines(repo, base, head)
    if not changes:
        return []
    sides = {"base": tree_files(repo, base), "head": tree_files(repo, head)}
    features = {"base": counted_features(file_at(repo, base, "Cargo.toml")), "head": counted_features(file_at(repo, head, "Cargo.toml"))}
    tests = {side: uncounted_files(files, features[side]) for side, files in sides.items()}
    measured = []
    for path, (removed, added) in sorted(changes.items()):
        if path.endswith(".md"):
            continue
        if not path.endswith(".rs"):
            measured.append(path)
            continue
        in_base, in_head = path in sides["base"], path in sides["head"]
        test_in_base = not in_base or path in tests["base"]
        test_in_head = not in_head or path in tests["head"]
        if test_in_base and test_in_head:
            continue
        if not removed and not added:
            measured.append(path)
            continue
        inline = {
            "base": uncounted_lines(sides["base"].get(path, ""), features["base"]),
            "head": uncounted_lines(sides["head"].get(path, ""), features["head"]),
        }
        lines = [("base", number, text) for number, text in removed] + [("head", number, text) for number, text in added]
        if any(not is_comment_or_blank(text) and number not in inline[side] for side, number, text in lines):
            measured.append(path)
    return measured


def builds_every_target(path: str) -> bool:
    """Whether a changed path is an input of every build (`BUILD_INPUTS`)."""
    return path in BUILD_INPUTS


def file_at(repo: Path, commit: str | None, path: str) -> str | None:
    """The text of `path` at `commit` (the working tree when `None`), or `None` where it holds no
    such file."""
    if commit is None:
        found_file = repo / path
        return found_file.read_text(encoding="utf-8", errors="replace") if found_file.is_file() else None
    found = subprocess.run(
        ["git", "-C", str(repo), "show", f"{commit}:{path}"], check=False, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    )
    return found.stdout.decode("utf-8", errors="replace") if found.returncode == 0 else None


def bench_sources(manifest: str) -> dict[str, list[str]]:
    """Each `[[bench]]` of a manifest with the files that can be its root: its `path`, else
    `benches/<name>.rs` and `benches/<name>/main.rs`, as cargo finds a target's root."""
    out: dict[str, list[str]] = {}
    for bench in tomllib.loads(manifest).get("bench", []):
        name = str(bench["name"])
        out[name] = [str(bench["path"])] if "path" in bench else [f"benches/{name}.rs", f"benches/{name}/main.rs"]
    return out


def bench_files(repo: Path, commit: str | None) -> dict[str, set[str]]:
    """Each bench target of `commit`'s manifest (the working tree's when `None`) with the files its build reads outside `src/`: its
    root and every module file the root declares, to every depth, under any configuration (a
    support file under `benches/`, or one under `tests/` a `#[path]` names)."""
    manifest = file_at(repo, commit, "Cargo.toml")
    if manifest is None:
        return {}
    out: dict[str, set[str]] = {}
    for name, roots in bench_sources(manifest).items():
        files: set[str] = set()
        todo = [(path, True) for path in roots]
        while todo:
            path, root = todo.pop()
            if path in files:
                continue
            text = file_at(repo, commit, path)
            if text is None:
                continue
            files.add(path)
            todo += [(child, False) for child, _ in declared_modules(path, text, root)]
        out[name] = files
    return out


def affected(repo: Path, base: str, head: str) -> str:
    """The bench targets the change from `base` to `head` can reach, as `benches` takes them: the
    targets joined by `; `, `none` or `every target` (the module's doc: `affected`)."""
    changed = git(repo, "diff", "--no-renames", "--name-only", base, head).splitlines()
    # A change the script cannot place reaches every target but those whose row of the map names
    # paths (`bench_paths`), which only a change to those paths, or to their own sources, reaches.
    every = any(builds_every_target(path) for path in changed)
    order = chosen_benches(git(repo, "show", f"{head}:Cargo.toml"))
    readme = file_at(repo, head, "benches/README.md")
    narrow = bench_paths(readme) if readme is not None and MAP_HEADING in readme else {}
    reached: set[str] = set()
    outside = [path for path in changed if not path.startswith("src/")]
    if outside:
        reach: dict[str, set[str]] = {}
        for commit in (base, head):
            for name, files in bench_files(repo, commit).items():
                reach.setdefault(name, set()).update(files)
        reads: dict[str, list[str]] = {}
        for commit in (base, head):
            readme = file_at(repo, commit, "benches/README.md")
            if readme is not None and MAP_HEADING in readme:
                for name, listed in bench_reads(readme).items():
                    reads.setdefault(name, []).extend(listed)
        for path in outside:
            hit = {name for name, files in reach.items() if path in files}
            hit |= {name for name, listed in reads.items() if any(read_reaches(entry, path) for entry in listed)}
            if hit:
                reached |= hit
            elif path.startswith("benches/") and not path.endswith(".md") and path not in BENCH_RECORDS:
                every = True
    paths = measured_paths(repo, base, head)
    if paths:
        readme = git(repo, "show", f"{head}:benches/README.md")
        table = bench_map(readme)
        vocabulary = {subtree for subtrees in table.values() for subtree in subtrees}
        # A subtree the map says no target reaches moves no count; one it does not place at all
        # may reach any target.
        subtrees = {subtree_of(path) for path in paths} - (unreached_modules(readme) - vocabulary)
        if not subtrees <= vocabulary:
            every = True
        reached |= {t for t in order if t not in narrow and subtrees & set(table.get(t, []))}
        reached |= {t for t, listed in narrow.items() if any(path_reaches(entry, path) for entry in listed for path in paths)}
    targets = [t for t in order if t in reached or (every and t not in narrow)]
    if every and targets == order:
        return EVERY_TARGET
    return "; ".join(targets) if targets else NO_TARGET


def cmd_affected(args: argparse.Namespace) -> int:
    print(affected(Path(args.repo), args.base, args.head))
    return 0


def parse_callgrind(text: str) -> int:
    """The instructions a callgrind output file counted: its `totals:` line, else its
    `summary:` line (the file format's two forms of the run's total, Callgrind's manual,
    "Callgrind Format Specification"). A file with neither is refused."""
    for key in ("totals:", "summary:"):
        for line in text.splitlines():
            if line.startswith(key):
                return int(line[len(key):].split()[0])
    raise ValueError("a callgrind output with no `totals:` or `summary:` line")


def callgrind_batched(text: str) -> bool:
    """Whether a callgrind output names a `Bencher::iter_batched*` function: the row was timed
    through a batched form, its setup counted with its routine."""
    return any(BATCHED_FRAME.search(line) for line in text.splitlines())


def dhat_batched(text: str) -> bool:
    """Whether a DHAT output's frame table holds a `Bencher::iter_batched*` frame."""
    return any(BATCHED_FRAME.search(frame) for frame in json.loads(text)["ftbl"])


def callgrind_functions(text: str) -> dict[str, int]:
    """Every function a callgrind output file names (`fn=` and `cfn=`, compressed or not, the
    file format's `(id) name` defining an id and `(id)` alone naming it again) with the
    instructions counted in it, its own: the cost lines under its `fn=`, less the line after
    each `calls=`, which is the call's inclusive cost."""
    names: dict[str, str] = {}
    own: dict[str, int] = {}
    current: str | None = None
    after_calls = False

    def named(spec: str) -> str:
        spec = spec.strip()
        match = re.fullmatch(r"\((\d+)\)(?:\s+(.*))?", spec)
        if match is None:
            return spec
        if match.group(2) is not None:
            names[match.group(1)] = match.group(2)
        return names.get(match.group(1), spec)

    for line in text.splitlines():
        if line.startswith("fn="):
            current = named(line[3:])
            own.setdefault(current, 0)
            after_calls = False
        elif line.startswith("cfn="):
            own.setdefault(named(line[4:]), 0)
        elif line.startswith("calls="):
            after_calls = True
        elif line[:1].isdigit() or line[:1] in ("+", "-", "*"):
            if after_calls:
                after_calls = False
                continue
            fields = line.split()
            if current is not None and len(fields) >= 2 and fields[1].isdigit():
                own[current] += int(fields[1])
    return own


def parse_dhat(text: str) -> tuple[int, int]:
    """The blocks and bytes a DHAT output file counted inside the timed routine: the sum of
    `tbk` and `tb` over every program point whose frames (`fs`, indices into `ftbl`) hold a
    `Bencher::iter*` frame (DHAT's JSON form, `dhatFileVersion` 2)."""
    data = json.loads(text)
    if data.get("dhatFileVersion") != 2:
        raise ValueError(f"a DHAT output of version {data.get('dhatFileVersion')!r}, not 2")
    frames: list[str] = data["ftbl"]
    inside = {i for i, frame in enumerate(frames) if ROUTINE_FRAME.search(frame)}
    blocks = 0
    bytes_ = 0
    for point in data["pps"]:
        if inside.intersection(point["fs"]):
            blocks += int(point["tbk"])
            bytes_ += int(point["tb"])
    return blocks, bytes_


def listed(stdout: str) -> list[str]:
    """The ids a Criterion binary prints under `--list` (`<id>: benchmark`)."""
    return [line[: -len(": benchmark")] for line in stdout.splitlines() if line.endswith(": benchmark")]


def ran_once(stdout: str, row: str) -> bool:
    """Criterion's test mode ran exactly the named row: `Testing <id>` once, then `Success`."""
    lines = stdout.splitlines()
    testing = [line for line in lines if line.startswith("Testing ")]
    return testing == [f"Testing {row}"] and "Success" in lines


def codegen_units(text: str | None) -> int | None:
    """The `--codegen-units` setting: empty is none (the build as the manifest sets it), else a
    whole number from 1 to 256; anything else is refused (`ValueError`)."""
    text = (text or "").strip()
    if not text:
        return None
    if not re.fullmatch(r"[1-9][0-9]{0,2}", text) or int(text) > 256:
        raise ValueError(f"codegen units must be a whole number from 1 to 256, not {text!r}")
    return int(text)


def units_named(settings: list[str]) -> str:
    """The cells' codegen-unit settings in words: `None`, no number given, is the manifest's."""
    return ", ".join("as each commit's manifest sets it" if s == "None" else s for s in settings)


def build_env(environ: dict[str, str], units: int | None, layout: str = UNNAMED_LINK_LAYOUT) -> dict[str, str]:
    """The build's environment: the job's, with the bench profile's codegen units set when asked
    and left to the manifest (the variable removed) when not, and the link layout's flags added
    after the rustc flags the job already gives (`CARGO_ENCODED_RUSTFLAGS` when the job sets it,
    as cargo then reads no other, else `RUSTFLAGS`); `unchanged` adds none. A tree's
    `build.rustflags` is not read once these are set, as cargo reads one source of flags."""
    env = dict(environ)
    env.pop(CODEGEN_UNITS_ENV, None)
    if units is not None:
        env[CODEGEN_UNITS_ENV] = str(units)
    flags = LINK_LAYOUTS[layout][0]
    if flags and "CARGO_ENCODED_RUSTFLAGS" in env:
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join([f for f in env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f") if f] + flags)
    elif flags:
        env["RUSTFLAGS"] = " ".join([*env.get("RUSTFLAGS", "").split(), *flags])
    return env


def layouts_named(settings: list[str]) -> str:
    """The cells' link layouts in words, each with its setting's name."""
    return ", ".join(f"{s} ({LINK_LAYOUTS[s][1]})" if s in LINK_LAYOUTS else s for s in settings)


def build(tree: Path, bench: str, units: int | None = None, layout: str = UNNAMED_LINK_LAYOUT, features: str = FEATURES) -> Path:
    """Build one bench of the tree with `features` and give its executable, with the bench
    profile's codegen units set to `units` when given and linked by the layout `layout`
    (`LINK_LAYOUTS`)."""
    out = subprocess.run(
        ["cargo", "bench", "--no-run", "--features", features, "--bench", bench, "--message-format=json-render-diagnostics"],
        cwd=tree,
        env=build_env(dict(os.environ), units, layout),
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    ).stdout
    for line in out.splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        target = message.get("target", {})
        if message.get("reason") == "compiler-artifact" and target.get("name") == bench and "bench" in target.get("kind", []):
            if message.get("executable"):
                return Path(message["executable"])
    raise RuntimeError(f"cargo built no executable for the bench {bench}")


def build_shim(scratch: Path) -> Path:
    """The entropy library, built from `ENTROPY_SHIM` by the runner's C compiler."""
    scratch.mkdir(parents=True, exist_ok=True)
    source = scratch / "entropy.c"
    source.write_text(ENTROPY_SHIM, encoding="utf-8")
    library = scratch / "entropy.so"
    subprocess.run(["cc", "-O2", "-shared", "-fPIC", "-o", str(library), str(source)], check=True)
    return library


def counted_env(environ: dict[str, str], shim: Path) -> dict[str, str]:
    """The whole environment of the counted process: `FIXED_ENV`, the bench's variables of
    `FORWARDED_ENV` that the job sets, and the entropy library preloaded."""
    env = dict(FIXED_ENV)
    env.update({key: environ[key] for key in FORWARDED_ENV if key in environ})
    env["LD_PRELOAD"] = str(shim)
    return env


def counted_command(setarch: str, valgrind: str, tool_args: list[str], exe: Path, row: str) -> list[str]:
    """The counted process's command: valgrind under `setarch -R` (no address-space
    randomization), the bench in Criterion's test mode on the one row."""
    return [setarch, platform.machine(), "-R", valgrind, "--quiet", *tool_args, str(exe), "--bench", "--test", "--exact", row]


def recipe(env: dict[str, str], shim_source: str = ENTROPY_SHIM) -> str:
    """A digest of what every side's counted process is given beside its commit (the
    environment, the command's form, the entropy library's source): cells of two recipes are
    not compared."""
    form = counted_command("setarch", "valgrind", ["<tool>"], Path("<bench>"), "<row>")
    text = json.dumps({"env": env, "command": form, "shim": shim_source}, sort_keys=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def version(command: list[str]) -> str:
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout.strip()


def frame_symbols(nm_text: str) -> list[str]:
    """The symbols of a binary's `nm -n --defined-only` listing of Criterion's timed frame,
    each with its address and the other names the listing gives at that address (a function
    folded into another, or an alias of one, shows here)."""
    at: dict[str, list[str]] = {}
    for line in nm_text.splitlines():
        parts = line.split(maxsplit=2)
        if len(parts) == 3:
            at.setdefault(parts[0], []).append(parts[2])
    found = []
    for address, symbols in at.items():
        for symbol in symbols:
            if ROUTINE_SYMBOL.search(symbol):
                others = [s for s in symbols if not ROUTINE_SYMBOL.search(s)]
                found.append(f"{address} {symbol}" + (f" (also named {', '.join(others)})" if others else ""))
    return found


def frame_report(functions: dict[str, int], top: int = 12) -> list[str]:
    """What a callgrind run that collected everything saw, read for a row that counted nothing
    inside Criterion's frame: how many functions it named, how many it could not name (an
    address in place of a name), the functions of the toggle, and the costliest functions."""
    unnamed = [name for name in functions if name.startswith("0x")]
    toggled = [name for name in functions if fnmatch.fnmatchcase(name, TOGGLE)]
    inside = [name for name in functions if ROUTINE_FRAME.search(name)]
    lines = [
        f"functions named {len(functions) - len(unnamed)}, unnamed (an address in place of a name) {len(unnamed)}",
        f"functions the toggle `{TOGGLE}` matches: {len(toggled)}",
    ]
    lines += [f"  toggle matches {name}: {functions[name]} instructions of its own" for name in toggled[:top]]
    lines += [f"  frame pattern matches {name}" for name in inside[:top] if name not in toggled]
    lines.append(f"the {top} costliest functions:")
    lines += [f"  {cost} {name}" for name, cost in sorted(functions.items(), key=lambda kv: -kv[1])[:top]]
    return lines


# The address the tool loads a position-independent program at on Linux (valgrind's ELF loader,
# `m_ume/elf.c`), with address-space randomization off: an unnamed address of such a program
# less this is its address in the file. A program linked at a fixed address is loaded there.
PIE_LOAD_BASE = 0x108000

# How many of a binary's unnamed functions the diagnostic looks up in the file's own table.
UNNAMED_LOOKED_UP = 5


def callgrind_objects(text: str) -> dict[str, tuple[int, int]]:
    """For each object of a callgrind output (`ob=`, compressed or not), how many functions
    under it (`fn=`) the tool named and how many it named by an address alone."""
    names: dict[str, str] = {}
    seen: dict[str, set[str]] = {}
    current = "???"

    def named(spec: str) -> str:
        spec = spec.strip()
        match = re.fullmatch(r"\((\d+)\)(?:\s+(.*))?", spec)
        if match is None:
            return spec
        if match.group(2) is not None:
            names[match.group(1)] = match.group(2)
        return names.get(match.group(1), spec)

    fn_names: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("ob="):
            current = named(line[3:])
        elif line.startswith("fn="):
            spec = line[3:].strip()
            match = re.fullmatch(r"\((\d+)\)(?:\s+(.*))?", spec)
            if match is None:
                function = spec
            else:
                if match.group(2) is not None:
                    fn_names[match.group(1)] = match.group(2)
                function = fn_names.get(match.group(1), spec)
            seen.setdefault(current, set()).add(function)
    return {
        ob: (sum(1 for f in fns if not f.startswith("0x")), sum(1 for f in fns if f.startswith("0x")))
        for ob, fns in seen.items()
    }


def callgrind_unnamed(text: str, binary: str) -> list[tuple[int, int]]:
    """The functions of the object whose file name is `binary` that a callgrind output names by
    an address alone, with their own instructions, the costliest ahead."""
    functions = callgrind_functions(text)
    in_binary: set[str] = set()
    current = ""
    obs: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("ob="):
            spec = line[3:].strip()
            match = re.fullmatch(r"\((\d+)\)(?:\s+(.*))?", spec)
            if match is not None and match.group(2) is not None:
                obs[match.group(1)] = match.group(2)
            current = obs.get(match.group(1), spec) if match is not None else spec
        elif line.startswith("fn=") and Path(current).name == binary:
            name = line[3:].strip()
            match = re.fullmatch(r"\(\d+\)\s+(.*)", name)
            in_binary.add(match.group(1) if match else name)
    unnamed = [(int(name, 16), cost) for name, cost in functions.items() if name in in_binary and re.fullmatch(r"0x[0-9a-fA-F]+", name)]
    return sorted(unnamed, key=lambda pair: -pair[1])


def elf_type(header_text: str) -> str:
    """The ELF type `readelf -h` gives (`DYN`, `EXEC`), or `?`."""
    match = re.search(r"^\s*Type:\s+(\S+)", header_text, re.MULTILINE)
    return match.group(1) if match else "?"


def elf_sections(text: str) -> list[tuple[str, int, int]]:
    """The sections `readelf -SW` lists that have an address or a size: name, address, size."""
    found = []
    for line in text.splitlines():
        match = re.match(r"^\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+)\s", line)
        # the table's opening row, the null section, has no name, no address and no size
        if match and (int(match.group(2), 16), int(match.group(3), 16)) != (0, 0):
            found.append((match.group(1), int(match.group(2), 16), int(match.group(3), 16)))
    return found


def function_symbol_counts(text: str) -> dict[str, int]:
    """The defined functions of each symbol table `readelf -sW` lists (`.symtab`, `.dynsym`)."""
    counts: dict[str, int] = {}
    table = "?"
    for line in text.splitlines():
        heading = re.match(r"^Symbol table '([^']+)'", line)
        if heading:
            table = heading.group(1)
            counts.setdefault(table, 0)
            continue
        fields = line.split()
        if len(fields) >= 8 and fields[3] == "FUNC" and fields[6] != "UND":
            counts[table] = counts.get(table, 0) + 1
    return counts


def file_symbol(nm_text: str, address: int) -> str:
    """The symbol of an `nm -n --defined-only` listing at or below a file address, with the
    offset into it, or `no symbol`."""
    best: tuple[int, str] | None = None
    for line in nm_text.splitlines():
        parts = line.split(maxsplit=2)
        if len(parts) != 3 or parts[1] not in ("t", "T", "w", "W", "i"):
            continue
        try:
            value = int(parts[0], 16)
        except ValueError:
            continue
        if value <= address and (best is None or value >= best[0]):
            best = (value, parts[2])
    return "no symbol" if best is None else f"{best[1]}+{address - best[0]:#x}"


def section_of(sections: list[tuple[str, int, int]], address: int) -> str:
    for name, start, size in sections:
        if start <= address < start + size and size > 0:
            return name
    return "no section"


def run_text(command: list[str]) -> str:
    """A command's standard output, or the line that says it could not be read."""
    try:
        return subprocess.run(command, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=600).stdout
    except (OSError, subprocess.SubprocessError) as error:
        return f"<{' '.join(command[:2])} could not be read: {error}>"


def binary_report(exe: Path, nm_text: str, collected: str, setarch: str, valgrind: str, tree: Path, env: dict[str, str]) -> list[str]:
    """What settles why the tool names only part of a binary: the binary's ELF header, program
    headers and sections with their sizes and addresses, the linker its `.comment` names, its
    function symbols against the functions the tool named under it, the tool's own trace of
    reading the binary's symbols, and the symbol the file's table gives for the costliest
    functions the tool could not name. Every part that cannot be read says so."""
    lines: list[str] = []
    headers = run_text(["readelf", "-hlSW", str(exe)])
    lines.append("the binary's ELF header, program headers and sections (readelf -hlSW):")
    lines += [f"  {line}" for line in headers.splitlines()[:200]]
    comment = run_text(["readelf", "-p", ".comment", str(exe)])
    named = [line.split("]", 1)[1].strip() for line in comment.splitlines() if "]" in line and line.strip().startswith("[")]
    lines.append("the linker and compilers the binary's .comment names: " + ("; ".join(named) if named else f"none ({comment.strip()[:200] or 'empty'})"))
    symbols = function_symbol_counts(run_text(["readelf", "-sW", str(exe)]))
    lines.append("the binary's defined functions by symbol table: " + (", ".join(f"{t} {n}" for t, n in sorted(symbols.items())) or "none read"))
    per_object = callgrind_objects(collected)
    lines.append("functions the tool named and named by an address alone, by object:")
    for ob, (named_n, unnamed_n) in sorted(per_object.items(), key=lambda kv: -sum(kv[1])):
        mark = " (the binary)" if Path(ob).name == exe.name else ""
        lines.append(f"  {ob}{mark}: named {named_n}, unnamed {unnamed_n}")
    kind = elf_type(headers)
    sections = elf_sections(headers)
    biases = [PIE_LOAD_BASE] if kind == "DYN" else [0]
    lines.append(f"the costliest functions of the binary the tool could not name, each looked up in the file's table (ELF type {kind}, the load address taken {', '.join(hex(b) for b in biases)}):")
    for address, cost in callgrind_unnamed(collected, exe.name)[:UNNAMED_LOOKED_UP]:
        for bias in biases:
            in_file = address - bias
            lines.append(f"  {address:#x} ({cost} instructions): file {in_file:#x} in {section_of(sections, in_file)}, {file_symbol(nm_text, in_file)}")
    trace_file = exe.name
    command = [setarch, platform.machine(), "-R", valgrind, "-v", "--tool=none", "--trace-symtab=yes", f"--trace-symtab-patt=*{trace_file}*", str(exe), "--bench", "--list"]
    try:
        proc = subprocess.run(command, cwd=tree, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=ROW_TIMEOUT)
        trace = proc.stderr.splitlines()
        records = [line for line in trace if "rec(" in line]
        lines.append(f"the tool's trace of reading the binary's symbols (valgrind -v --trace-symtab=yes, exit {proc.returncode}): {len(trace)} lines, symbol records (`rec(`) {len(records)}; its lines but the records:")
        lines += [f"  {line}" for line in [line for line in trace if "rec(" not in line][:150]]
    except (OSError, subprocess.SubprocessError) as error:
        lines.append(f"the tool's trace of reading the binary's symbols could not be run: {error}")
    return lines


def row_diagnostic(tree: Path, exe: Path, row: str, scratch: Path, env: dict[str, str], heading: str) -> str:
    """What the job can say of a row's count: the binary's symbols of Criterion's frame, the row run
    once more under callgrind collecting everything (no toggle, no `--quiet`), its functions
    read by `frame_report`, the binary's layout and the tool's reading of its symbols
    (`binary_report`) and the tool's last words. Every part that cannot be read says so; the
    diagnostic never raises."""
    lines = [f"DIAGNOSTIC of {row!r}: {heading}"]
    nm_text = ""
    try:
        nm_text = subprocess.run(["nm", "-n", "--defined-only", str(exe)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True).stdout
        symbols = frame_symbols(nm_text)
        lines.append(f"the binary's symbols of the frame: {len(symbols)}")
        lines += [f"  {s}" for s in symbols[:40]]
    except (OSError, subprocess.CalledProcessError) as error:
        lines.append(f"the binary's symbols could not be read: {error}")
    try:
        out_file = scratch / "callgrind.all.out"
        if out_file.exists():
            out_file.unlink()
        setarch = shutil.which("setarch")
        valgrind = shutil.which("valgrind")
        if setarch is None or valgrind is None:
            raise OSError("no setarch or no valgrind on PATH")
        tool_args = ["--tool=callgrind", f"--callgrind-out-file={out_file}", "--collect-atstart=yes", "--compress-strings=no", "--compress-pos=no"]
        command = [c for c in counted_command(setarch, valgrind, tool_args, exe, row) if c != "--quiet"]
        proc = subprocess.run(command, cwd=tree, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=ROW_TIMEOUT)
        lines.append(f"the row run again collecting everything: exit {proc.returncode}")
        collected = out_file.read_text(encoding="utf-8")
        lines += frame_report(callgrind_functions(collected))
        lines += binary_report(exe, nm_text, collected, setarch, valgrind, tree, env)
        lines.append("the tool's last words:")
        lines += [f"  {line}" for line in proc.stderr.splitlines()[-20:]]
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        lines.append(f"the row could not be run again: {error}")
    return "\n".join(lines)


def run_row(tree: Path, exe: Path, row: str, scratch: Path, tool: str, env: dict[str, str]) -> tuple[dict[str, int], bool]:
    """One run of one row under one tool, in the environment `env` (`counted_env`): its
    counts, and whether the row was timed through a batched form (its setup counted with its
    routine)."""
    out_file = scratch / f"{tool}.out"
    if out_file.exists():
        out_file.unlink()
    if tool == "callgrind":
        tool_args = ["--tool=callgrind", f"--callgrind-out-file={out_file}", f"--toggle-collect={TOGGLE}"]
    else:
        tool_args = ["--tool=dhat", f"--dhat-out-file={out_file}", "--num-callers=500"]
    # both found on the job's PATH: the counted process's own PATH is `FIXED_ENV`'s
    setarch = shutil.which("setarch")
    valgrind = shutil.which("valgrind")
    if setarch is None or valgrind is None:
        raise RuntimeError("no setarch or no valgrind on PATH")
    proc = subprocess.run(
        counted_command(setarch, valgrind, tool_args, exe, row),
        cwd=tree,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=ROW_TIMEOUT,
    )
    if proc.returncode != 0 or not ran_once(proc.stdout, row):
        raise RuntimeError(f"the row {row!r} under {tool} did not run once (exit {proc.returncode}): {proc.stderr[-2000:]}")
    text = out_file.read_text(encoding="utf-8")
    if tool == "callgrind":
        instructions = parse_callgrind(text)
        if instructions == 0:
            # the toggle matched no frame: the routine was never counted; the diagnostic says
            # what the binary and the tool held instead
            diagnostic = row_diagnostic(tree, exe, row, scratch, env, f"no instruction counted inside `{TOGGLE}`")
            print(diagnostic, file=sys.stderr, flush=True)
            raise RuntimeError(f"the row {row!r} under callgrind counted no instruction inside `{TOGGLE}`\n{diagnostic}")
        return {"instructions": instructions}, callgrind_batched(text)
    blocks, bytes_ = parse_dhat(text)
    return {"blocks": blocks, "bytes": bytes_}, dhat_batched(text)


def cmd_measure(args: argparse.Namespace) -> int:
    tree = Path(args.tree)
    units = codegen_units(args.codegen_units)
    cell: dict[str, Any] = {"bench": args.bench, "side": args.side, "sha": args.sha, "repeats": args.repeats}
    cell["codegen_units"] = units
    cell["link_layout"] = args.link_layout
    cell["features"] = args.features
    cell["rustc"] = version(["rustc", "--version"])
    cell["valgrind"] = version(["valgrind", "--version"])
    manifest = (tree / "Cargo.toml").read_text(encoding="utf-8")
    rows: dict[str, dict[str, list[int]]] = {}
    setup_counted: list[str] = []
    scratch = Path(args.scratch)
    scratch.mkdir(parents=True, exist_ok=True)
    env = counted_env(dict(os.environ), scratch / "entropy.so")
    cell["recipe"] = recipe(env)
    if args.bench not in bench_names(manifest):
        cell["absent"] = True
    else:
        exe = build(tree, args.bench, units, args.link_layout, args.features)
        ids = listed(
            subprocess.run([str(exe), "--bench", "--list"], cwd=tree, check=True, stdout=subprocess.PIPE, text=True).stdout
        )
        build_shim(scratch)
        diagnose = args.diagnose == "true"
        for row in ids:
            counts: dict[str, list[int]] = {metric: [] for metric in METRICS}
            batched = False
            for _ in range(args.repeats):
                for tool in ("callgrind", "dhat"):
                    values, in_batch = run_row(tree, exe, row, scratch, tool, env)
                    batched = batched or in_batch
                    for metric, value in values.items():
                        counts[metric].append(value)
            rows[row] = counts
            if diagnose:
                # asked for once: what the binary and the tool hold, on a row that counted
                diagnose = False
                heading = f"asked for; counted {counts['instructions']} instructions inside `{TOGGLE}`"
                print(row_diagnostic(tree, exe, row, scratch, env, heading), file=sys.stderr, flush=True)
            if batched:
                setup_counted.append(row)
            print(f"{row}: " + ", ".join(f"{m} {counts[m]}" for m in METRICS), flush=True)
    cell["rows"] = rows
    cell["setup_counted"] = setup_counted
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(cell, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


def read_cells(folder: Path) -> list[dict[str, Any]]:
    cells = []
    for path in sorted(folder.rglob("*.json")):
        cell = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(cell, dict) and cell.get("side") in SIDES and "bench" in cell and "rows" in cell:
            cells.append(cell)
    return cells


def metric_status(a: list[int], b: list[int], again: list[int]) -> str:
    """One count of one row: `unstable` when a side's own runs disagree or A and A' disagree,
    else `same` or `moved` by A against B. No tolerance: a count is equal or it is not."""
    if len(set(a)) != 1 or len(set(b)) != 1 or len(set(again)) != 1 or a[0] != again[0]:
        return "unstable"
    return "same" if a[0] == b[0] else "moved"


def compare(
    cells: list[dict[str, Any]],
    base: str,
    head: str,
    benches: list[str],
    claimed: list[str],
    not_run: list[str] | None = None,
) -> dict[str, Any]:
    """`stage1.json` from the cells: every row's counts on A, B and A', the moved rows, the
    unstable rows, the claimed rows the run cannot judge, the new and removed rows, the claimed
    rows no counted bench holds, the rows whose counts hold their setup, and every refusal."""
    refused: list[str] = []
    with_setup: set[str] = set()
    # the benches whose cell was found once on every side, and the benches each row was read in:
    # a row one side alone holds is new or removed only where its bench is whole
    whole: set[str] = set()
    read_in: dict[str, set[str]] = {}
    sides: dict[str, dict[str, dict[str, list[int]]]] = {side: {} for side in SIDES}
    tools: dict[str, set[str]] = {"rustc": set(), "valgrind": set(), "recipe": set(), "codegen_units": set(), "link_layout": set()}
    # the features each side was built with, a cell of a script before #1519 built with `FEATURES`
    features: dict[str, set[str]] = {side: set() for side in SIDES}
    for bench in benches:
        if all(len([c for c in cells if c["bench"] == bench and c["side"] == side]) == 1 for side in SIDES):
            whole.add(bench)
        for side in SIDES:
            found = [c for c in cells if c["bench"] == bench and c["side"] == side]
            if len(found) != 1:
                refused.append(f"{bench} on {side}: {len(found)} cells, not one")
                continue
            cell = found[0]
            expected = head if side == "head" else base
            if cell.get("sha") != expected:
                refused.append(f"{bench} on {side}: read at {cell.get('sha')}, not {expected}")
            for key in tools:
                tools[key].add(str(cell.get(key, UNNAMED_LINK_LAYOUT if key == "link_layout" else None)))
            features[side].add(str(cell.get("features", FEATURES)))
            for row, counts in cell["rows"].items():
                read_in.setdefault(row, set()).add(bench)
                if row in sides[side]:
                    refused.append(f"{row} on {side}: read in two benches")
                    continue
                sides[side][row] = counts
            with_setup.update(cell.get("setup_counted", []))
    for key, seen in tools.items():
        if len(seen) > 1 and key == "codegen_units":
            refused.append(f"the cells were built under more than one setting of the bench profile's codegen units: {units_named(sorted(seen))}")
        elif len(seen) > 1 and key == "link_layout":
            refused.append(f"the cells were linked under more than one link layout: {layouts_named(sorted(seen))}")
        elif len(seen) > 1:
            refused.append(f"the cells were read with more than one {key}: {sorted(seen)}")
    for side in SIDES:
        if len(features[side]) > 1:
            refused.append(f"the cells of {side} were built with more than one feature set: {sorted(features[side])}")
    if features["base"] != features["again"]:
        refused.append(f"A' was built with the features {sorted(features['again'])}, not A's {sorted(features['base'])}")

    read = set().union(*(set(sides[side]) for side in SIDES))
    rows: dict[str, Any] = {}
    moved: list[str] = []
    unstable: list[str] = []
    new: list[str] = []
    removed: list[str] = []
    names = {"base": "A", "head": "B", "again": "A'"}
    for row in sorted(read):
        held = [side for side in SIDES if row in sides[side]]
        if read_in[row] <= whole and held == ["head"]:
            new.append(row)
            continue
        if read_in[row] <= whole and held == ["base", "again"]:
            removed.append(row)
            continue
        missing = [names[side] for side in SIDES if row not in sides[side]]
        if missing:
            refused.append(f"{row}: not read on {', '.join(missing)}")
            continue
        a, b, again = (sides[side][row] for side in SIDES)
        status = {m: metric_status(a[m], b[m], again[m]) for m in METRICS}
        entry = {"base": a, "head": b, "again": again, "status": status, "setup_counted": row in with_setup}
        rows[row] = entry
        # a row with a count that is not exact on this run is unstable, never moved, whatever
        # its other counts read
        if "unstable" in status.values():
            unstable.append(row)
        elif "moved" in status.values():
            moved.append(row)
    return {
        "base": base,
        "head": head,
        "rustc": sorted(tools["rustc"]),
        "valgrind": sorted(tools["valgrind"]),
        "recipe": sorted(tools["recipe"]),
        "codegen_units": sorted(tools["codegen_units"]),
        "link_layout": sorted(tools["link_layout"]),
        "features": {side: sorted(features[side]) for side in SIDES},
        # a run whose A and B were built with different features compares two builds, not a
        # change: its rows are a record and its verdict is no entry's
        "record_only": features["base"] != features["head"],
        "benches": benches,
        "not_run": list(not_run or []),
        "excluded": EXCLUDED,
        "claimed": claimed,
        "moved": moved,
        "moved_unclaimed": [row for row in moved if row not in claimed],
        "unstable": unstable,
        "cannot_judge": [row for row in claimed if row in unstable],
        "new": new,
        "removed": removed,
        "claimed_one_side": [row for row in claimed if row in new or row in removed],
        "claimed_not_read": [row for row in claimed if row not in read],
        "setup_counted": [row for row in rows if row in with_setup],
        "refused": refused,
        "verdict": "refused" if refused else "record" if features["base"] != features["head"] else "read",
        "rows": rows,
    }


def row_reading(entry: dict[str, Any]) -> str:
    """One row of `stage1.json` read by the rule of `docs/SPEED-LOOP.md` ("Each row's reading"):
    `slower`, `faster` or `level`; `not exact` for a row whose counts the run could not judge."""
    if "unstable" in entry["status"].values():
        return "not exact"
    a = {m: entry["base"][m][0] for m in METRICS}
    b = {m: entry["head"][m][0] for m in METRICS}
    rise = b["instructions"] - a["instructions"]

    def past_bounds(change: int) -> bool:
        return change > SLOWER_INSTRUCTIONS and change * 100 > a["instructions"] * SLOWER_PERCENT

    if past_bounds(rise) or b["blocks"] > a["blocks"] or b["bytes"] > a["bytes"]:
        return "slower"
    if past_bounds(-rise) or b["blocks"] < a["blocks"] or b["bytes"] < a["bytes"]:
        return "faster"
    return "level"


def verdict_lines(result: dict[str, Any]) -> list[str]:
    """The verdict of a `stage1.json`: its one line of counts, each slower row with its counts and
    each row the run could not judge."""
    readings = {row: row_reading(entry) for row, entry in result["rows"].items()}
    count = {kind: sum(1 for r in readings.values() if r == kind) for kind in ("faster", "slower")}
    lines = [
        f"rows {len(result['rows'])} moved {len(result['moved'])} faster {count['faster']} "
        f"slower {count['slower']} new {len(result['new'])} removed {len(result['removed'])}"
    ]
    for row in sorted(readings):
        entry = result["rows"][row]
        if readings[row] == "slower":
            changes = ", ".join(f"{m} {entry['base'][m][0]} to {entry['head'][m][0]}" for m in METRICS if entry["base"][m][0] != entry["head"][m][0])
            lines.append(f"SLOWER {row}: {changes}")
        elif readings[row] == "not exact":
            lines.append(f"NOT EXACT {row}: its counts are not exact on this run, so it is read neither way")
    if not result.get("benches"):
        lines.append(NO_TARGET_COUNTED)
    if result.get("verdict") == "record":
        features = result.get("features", {})
        lines.append(RECORD_ONLY.format(base="; ".join(features.get("base", [])), head="; ".join(features.get("head", []))))
    for reason in result.get("refused", []):
        lines.append(f"REFUSED {reason}")
    return lines


def named(rows: list[str]) -> str:
    """Rows named in a verdict's parenthesis, each in backticks: a Criterion id holds spaces and
    commas, so a bare list could not be read back."""
    return ", ".join(f"`{row}`" for row in rows) or "none"


def no_row_reason(result: dict[str, Any]) -> str:
    """Why a run compared no row, as far as its `stage1.json` can say: no bench target selected,
    every row it read held by one side alone, or the benches it counted listing no row."""
    benches = result.get("benches") or []
    if not benches:
        return "no bench target was selected, so none was built or counted"
    if result.get("new") or result.get("removed"):
        return (f"every row read stood on one side alone: new {len(result.get('new') or [])}, "
                f"removed {len(result.get('removed') or [])}")
    return f"the bench targets counted listed no row: {', '.join(benches)}"


def run_verdict(result: dict[str, Any]) -> tuple[str, bool]:
    """The run's one verdict line and whether it is green, by the rule of `docs/SPEED-LOOP.md`
    ("The run's verdict"), each row read by `row_reading`. A refusal, or any row the run cannot
    read (a count not exact, a claimed row not read or read on one side alone), is `UNJUDGED`;
    a run that compared no row is `NO ROW READ`, with its reason (`no_row_reason`); a run of two
    feature sets is `RECORD ONLY` and judges nothing; a run that claims rows is `KEEP` when every
    claimed row reads faster and no row slower, else `DROP`; a run that claims none is `LEVEL`
    when no row reads slower, else `SLOWER`. Green for `KEEP`, `LEVEL` and `RECORD ONLY`
    alone."""
    refused = result.get("refused") or []
    if refused:
        return f"VERDICT: UNJUDGED (refused: {'; '.join(refused)})", False
    if not result.get("rows"):
        return NO_ROW_READ.format(why=no_row_reason(result)), False
    if result.get("verdict") == "record" or result.get("record_only"):
        return "VERDICT: RECORD ONLY", True
    readings = {row: row_reading(entry) for row, entry in result["rows"].items()}
    claimed = result.get("claimed") or []
    why = []
    not_exact = sorted(row for row, reading in readings.items() if reading == "not exact")
    if not_exact:
        why.append(f"not exact: {named(not_exact)}")
    if result.get("claimed_not_read"):
        why.append(f"claimed and not read: {named(result['claimed_not_read'])}")
    if result.get("claimed_one_side"):
        why.append(f"claimed and read on one side alone: {named(result['claimed_one_side'])}")
    unread = [row for row in claimed if row not in readings and row not in result.get("claimed_not_read", [])
              and row not in result.get("claimed_one_side", [])]
    if unread:
        why.append(f"claimed and not compared: {named(unread)}")
    if why:
        return f"VERDICT: UNJUDGED ({'; '.join(why)})", False
    slower = sorted(row for row, reading in readings.items() if reading == "slower")
    if not claimed:
        return ("VERDICT: LEVEL", True) if not slower else (f"VERDICT: SLOWER ({named(slower)})", False)
    not_faster = [row for row in claimed if readings[row] != "faster"]
    if not not_faster and not slower:
        return "VERDICT: KEEP", True
    return f"VERDICT: DROP (claimed not faster: {named(not_faster)}; slower: {named(slower)})", False


def cmd_verdict(args: argparse.Namespace) -> int:
    """The run's verdict line, then the lines that name its rows; exit 0 on a green verdict
    alone. A `stage1.json` that cannot be read is a run that cannot judge."""
    try:
        result = json.loads(Path(args.result).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        print(f"VERDICT: UNJUDGED (no stage1.json to read: {error})")
        return 1
    line, green = run_verdict(result)
    print(line)
    for row in verdict_lines(result):
        print(row)
    return 0 if green else 1


def build_heading(result: dict[str, Any]) -> str:
    """What build the counts were read from, as the summary's heading says it."""
    units = result.get("codegen_units", [])
    if not units:
        # no cell says nothing of a build: a count job may have built its bench and lost its cell
        return "No cell was read: the run names no build."
    if len(units) > 1:
        return f"Built with more than one setting of the bench profile's codegen units: {units_named(units)}."
    if units == ["None"]:
        return "Built with the bench profile as each commit's manifest sets it."
    return f"Built with the bench profile's codegen units set to {units[0]} on every side."


def layout_heading(result: dict[str, Any]) -> str | None:
    """How the counted builds were linked, as the summary's second line says it; no line when no
    cell was read."""
    layouts = result.get("link_layout", [])
    if not layouts:
        return None
    if len(layouts) > 1:
        return f"Linked under more than one link layout: {layouts_named(layouts)}."
    return f"Linked with the link layout {layouts_named(layouts)} on every side."


def claimed_rows(text: str | None) -> list[str]:
    """The claimed row ids of the `rows` input, separated by `;` or a line break: a Criterion
    id holds spaces and commas (`Script Parsing/...`, `compute_sighash (5 inputs, 5 outputs)`),
    and no id of the tree holds a semicolon."""
    return split_list(text)


def cmd_compare(args: argparse.Namespace) -> int:
    claimed = claimed_rows(args.rows)
    benches = json.loads(args.benches)
    not_run = json.loads(args.not_run) if args.not_run else []
    result = compare(read_cells(Path(args.cells)), args.base, args.head, benches, claimed, not_run)
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(build_heading(result))
    linked = layout_heading(result)
    if linked:
        print(linked)
    print(
        f"rows read on A, B and A': {len(result['rows'])}; moved: {len(result['moved'])}; unstable: {len(result['unstable'])}; "
        f"new: {len(result['new'])}; removed: {len(result['removed'])}"
    )
    for bench in result["not_run"]:
        print(f"NOT RUN {bench}: the benches input does not name it, so none of its rows is read")
    for row in result["moved"]:
        changes = ", ".join(
            f"{m} {result['rows'][row]['base'][m][0]} to {result['rows'][row]['head'][m][0]}"
            for m in METRICS
            if result["rows"][row]["status"][m] == "moved"
        )
        claim = "" if row in claimed else " (not claimed)"
        print(f"MOVED {row}: {changes}{claim}")
    for row in result["setup_counted"]:
        print(f"SETUP COUNTED {row}: timed through a batched form, its setup counted with its routine")
    for row in result["unstable"]:
        entry = result["rows"][row]
        readings = "; ".join(
            f"{m} A {entry['base'][m]}, A' {entry['again'][m]}, B {entry['head'][m]} ({entry['status'][m]})"
            for m in METRICS
            if entry["status"][m] != "same"
        )
        print(f"UNSTABLE {row}: {readings}")
    for row in result["cannot_judge"]:
        print(f"CANNOT JUDGE {row}: the change claims this row, and its counts are not exact on this run (its readings under UNSTABLE)")
    for row in result["new"]:
        print(f"NEW {row}: read on B alone, so not compared")
    for row in result["removed"]:
        print(f"REMOVED {row}: read on A and A' alone, so not compared")
    for row in result["claimed_one_side"]:
        kind = "new, read on B alone" if row in result["new"] else "removed, read on A and A' alone"
        print(f"CANNOT COMPARE {row}: the rows input claims it, and it is {kind}, so it has no count on the other side")
    for row in result["claimed_not_read"]:
        print(f"NOT READ {row}: the rows input claims it and no counted bench holds it")
    for reason in result["refused"]:
        print(f"::error::refused: {reason}")
    for line in verdict_lines(result):
        if not line.startswith(("SLOWER ", "NOT EXACT ", "REFUSED ")):
            print(line)
    return 1 if result["refused"] else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    benches = sub.add_parser("benches")
    benches.add_argument("--tree", default=str(ROOT))
    benches.add_argument("--only", default="", help="the bench targets to count, separated by semicolons; empty, every one")
    benches.add_argument("--base-features", default="", help="the features A and A' are built with beside FEATURES (the workflow's input `base_features`)")
    benches.add_argument("--head-features", default="", help="the features B is built with beside FEATURES (the workflow's input `head_features`)")
    benches.add_argument("--narrow", default="false", choices=("true", "false"), help="whether the run uses the narrowing (the workflow's `NARROWED`: the input `narrow` with no benches named), which other features refuse")
    benches.set_defaults(func=cmd_benches)

    measure = sub.add_parser("measure")
    measure.add_argument("--tree", required=True)
    measure.add_argument("--bench", required=True)
    measure.add_argument("--side", required=True, choices=SIDES)
    measure.add_argument("--sha", required=True)
    measure.add_argument("--repeats", type=int, default=2)
    measure.add_argument("--features", default=FEATURES, help="the features the bench is built with, the plan's `features_base` or `features_head`; FEATURES by default")
    measure.add_argument("--codegen-units", default=DEFAULT_CODEGEN_UNITS, help="the bench profile's codegen units for the build, 1 by default; empty, as the manifest sets them (the workflow's `manifest`)")
    measure.add_argument("--link-layout", default=DEFAULT_LINK_LAYOUT, choices=tuple(LINK_LAYOUTS), help="how the counted bench build is linked, the same on every side: system-linker (the default) or unchanged, the build's own layout (the workflow's input `link_layout`)")
    measure.add_argument("--diagnose", default="false", choices=("true", "false"), help="print the diagnostic of the bench's opening row once, on a row that counts (the workflow's input `diagnose`)")
    measure.add_argument("--scratch", type=cli_paths.output_text, default=os.environ.get("RUNNER_TEMP", ".") + "/stage1-scratch")
    measure.add_argument("--output", required=True, type=cli_paths.output_text)
    measure.set_defaults(func=cmd_measure)

    comp = sub.add_parser("compare")
    comp.add_argument("--cells", required=True)
    comp.add_argument("--base", required=True)
    comp.add_argument("--head", required=True)
    comp.add_argument("--benches", required=True, help="the bench list the plan chose, as JSON")
    comp.add_argument("--rows", default="")
    comp.add_argument("--not-run", default="", help="the bench targets the plan left out, as JSON")
    comp.add_argument("--output", required=True, type=cli_paths.output_text)
    comp.set_defaults(func=cmd_compare)

    aff = sub.add_parser("affected")
    aff.add_argument("--repo", default=str(ROOT), help="a clone holding both commits")
    aff.add_argument("base")
    aff.add_argument("head")
    aff.set_defaults(func=cmd_affected)

    verdict = sub.add_parser("verdict")
    verdict.add_argument("result", help="a stage1.json")
    verdict.set_defaults(func=cmd_verdict)

    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    sys.exit(main())

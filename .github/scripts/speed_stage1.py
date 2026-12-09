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
<row>`, and in `stage1.json` under `new` and `removed`), and neither is a refusal, so a run whose
only finding is such rows exits 0. A row is so named only where every cell of its bench was
found, one a side: a row that one read of a side holds and the other does not (A without A', or
A' without A) is a missing cell, not a new row, and is refused, as is a row id that two benches
of one side both read, a bench whose cell is missing, doubled or read at another commit (A' at
A's), and cells read with another toolchain, another valgrind or another recipe: the run is then
red and `stage1.json` names why. A claimed row that is new or removed cannot be compared, and the
run says so of it by name. A moved row is information, never a failure: the workflow gates
nothing.

    python3 -B .github/scripts/speed_stage1.py benches --tree <B's tree> [--only '<bench>; <bench>']
    python3 -B .github/scripts/speed_stage1.py measure --tree <tree> --bench <name>
        --side <base|head|again> --sha <sha> --output <cell.json> [--repeats N]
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
"""

from __future__ import annotations

import argparse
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
from typing import Any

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

# The features the bench tool measures with (`tools/bench-compare`).
FEATURES = "wallet"

# The frames of Criterion's timed routine: `Bencher::iter`, `iter_custom`, `iter_batched` and
# `iter_batched_ref` (and their `AsyncBencher` forms), each `#[inline(never)]` in Criterion 0.5.
# `iter_with_setup`, `iter_with_large_drop` and `iter_with_large_setup` match the pattern too
# and call `iter_batched`, so a nested toggle would switch collection off inside it; no bench
# of the tree uses them.
TOGGLE = "*criterion::bencher::*Bencher*::iter*"
ROUTINE_FRAME = re.compile(r"criterion::bencher::(?:Async)?Bencher\b.*::iter")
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
    if not named:
        return chosen, []
    faults = []
    for name in dict.fromkeys(named):
        if name in EXCLUDED:
            faults.append(f"`{name}` is a bench this stage reads no row of: {EXCLUDED[name]}")
        elif name not in chosen:
            faults.append(f"`{name}` names no bench target of the manifest")
    if faults:
        raise ValueError("; ".join(faults) + ". The bench targets are: " + ", ".join(chosen))
    return [n for n in chosen if n in named], [n for n in chosen if n not in named]


def cmd_benches(args: argparse.Namespace) -> int:
    manifest = (Path(args.tree) / "Cargo.toml").read_text(encoding="utf-8")
    try:
        benches, not_run = selected_benches(manifest, args.only)
    except ValueError as refusal:
        print(f"::error::the benches input is refused: {refusal}", file=sys.stderr)
        return 1
    print("matrix=" + json.dumps({"bench": benches}, separators=(",", ":")))
    print("benches=" + json.dumps(benches, separators=(",", ":")))
    print("not_run=" + json.dumps(not_run, separators=(",", ":")))
    print(f"count={len(benches)}")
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


def build(tree: Path, bench: str) -> Path:
    """Build one bench of the tree and give its executable."""
    out = subprocess.run(
        ["cargo", "bench", "--no-run", "--features", FEATURES, "--bench", bench, "--message-format=json-render-diagnostics"],
        cwd=tree,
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
            # the toggle matched no frame: the routine was never counted
            raise RuntimeError(f"the row {row!r} under callgrind counted no instruction inside `{TOGGLE}`")
        return {"instructions": instructions}, callgrind_batched(text)
    blocks, bytes_ = parse_dhat(text)
    return {"blocks": blocks, "bytes": bytes_}, dhat_batched(text)


def cmd_measure(args: argparse.Namespace) -> int:
    tree = Path(args.tree)
    cell: dict[str, Any] = {"bench": args.bench, "side": args.side, "sha": args.sha, "repeats": args.repeats}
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
        exe = build(tree, args.bench)
        ids = listed(
            subprocess.run([str(exe), "--bench", "--list"], cwd=tree, check=True, stdout=subprocess.PIPE, text=True).stdout
        )
        build_shim(scratch)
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
    tools: dict[str, set[str]] = {"rustc": set(), "valgrind": set(), "recipe": set()}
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
                tools[key].add(str(cell.get(key)))
            for row, counts in cell["rows"].items():
                read_in.setdefault(row, set()).add(bench)
                if row in sides[side]:
                    refused.append(f"{row} on {side}: read in two benches")
                    continue
                sides[side][row] = counts
            with_setup.update(cell.get("setup_counted", []))
    for key, seen in tools.items():
        if len(seen) > 1:
            refused.append(f"the cells were read with more than one {key}: {sorted(seen)}")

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
        "verdict": "refused" if refused else "read",
        "rows": rows,
    }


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
    return 1 if result["refused"] else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    benches = sub.add_parser("benches")
    benches.add_argument("--tree", default=str(ROOT))
    benches.add_argument("--only", default="", help="the bench targets to count, separated by semicolons; empty, every one")
    benches.set_defaults(func=cmd_benches)

    measure = sub.add_parser("measure")
    measure.add_argument("--tree", required=True)
    measure.add_argument("--bench", required=True)
    measure.add_argument("--side", required=True, choices=SIDES)
    measure.add_argument("--sha", required=True)
    measure.add_argument("--repeats", type=int, default=2)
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

    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    sys.exit(main())

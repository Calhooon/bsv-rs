#!/usr/bin/env python3
"""The counts of every bench row on a speed change's two commits (#1345).

The quiet host's timing is the speed loop's scarce resource (`docs/SPEED-LOOP.md`). Before a
change is timed, `.github/workflows/speed-stage1.yml` reads, on a hosted runner and for both
commits, A (`base`) and B (`head`), two counts of every bench row that a machine's load does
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

What the comparison says of a row, for each of its three counts: `same` when every run of A and
of B read one value; `moved` when each side's runs read one value and the two sides' values
differ; `unstable` when a side's own runs disagree (the count is not exact for that row on this
runner: it is named apart and never read as moved). A row is moved when any of its counts is.
A row that one side holds and the other does not is refused, as is a row id that two benches
of one side both read, a bench whose cell is missing, doubled or read at another commit, and
cells read with another toolchain or another valgrind: the run is then red and `stage1.json`
names why. A moved row is information, never a failure: the workflow gates
nothing.

    python3 -B .github/scripts/speed_stage1.py benches --tree <B's tree>
    python3 -B .github/scripts/speed_stage1.py measure --tree <tree> --bench <name>
        --side <base|head> --sha <sha> --output <cell.json> [--repeats N]
    python3 -B .github/scripts/speed_stage1.py compare --cells <dir> --base <sha> --head <sha>
        --benches <json list> --output <stage1.json> [--rows '<id>; <id>']

`benches` prints the workflow's outputs (`key=value`, one a line): the bench matrix read from the
tree's manifest, less the benches `EXCLUDED` names with their reasons. `measure` builds one bench
of the tree, lists its rows and runs each under both tools, writing one cell. `compare` reads
every cell, writes `stage1.json` and exits 1 naming each refusal, 0 otherwise.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SIDES = ("base", "head")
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


def bench_names(manifest: str) -> list[str]:
    """Every `[[bench]]` name of a manifest, in its order."""
    data = tomllib.loads(manifest)
    return [str(bench["name"]) for bench in data.get("bench", [])]


def chosen_benches(manifest: str) -> list[str]:
    return [name for name in bench_names(manifest) if name not in EXCLUDED]


def cmd_benches(args: argparse.Namespace) -> int:
    manifest = (Path(args.tree) / "Cargo.toml").read_text(encoding="utf-8")
    benches = chosen_benches(manifest)
    print("matrix=" + json.dumps({"bench": benches}, separators=(",", ":")))
    print("benches=" + json.dumps(benches, separators=(",", ":")))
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


def version(command: list[str]) -> str:
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout.strip()


def run_row(tree: Path, exe: Path, row: str, scratch: Path, tool: str) -> tuple[dict[str, int], bool]:
    """One run of one row under one tool: its counts, and whether the row was timed through a
    batched form (its setup counted with its routine)."""
    out_file = scratch / f"{tool}.out"
    if out_file.exists():
        out_file.unlink()
    if tool == "callgrind":
        tool_args = ["--tool=callgrind", f"--callgrind-out-file={out_file}", f"--toggle-collect={TOGGLE}"]
    else:
        tool_args = ["--tool=dhat", f"--dhat-out-file={out_file}", "--num-callers=500"]
    proc = subprocess.run(
        ["valgrind", "--quiet", *tool_args, str(exe), "--bench", "--test", "--exact", row],
        cwd=tree,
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
    if args.bench not in bench_names(manifest):
        cell["absent"] = True
    else:
        exe = build(tree, args.bench)
        ids = listed(
            subprocess.run([str(exe), "--bench", "--list"], cwd=tree, check=True, stdout=subprocess.PIPE, text=True).stdout
        )
        scratch = Path(args.scratch)
        scratch.mkdir(parents=True, exist_ok=True)
        for row in ids:
            counts: dict[str, list[int]] = {metric: [] for metric in METRICS}
            batched = False
            for _ in range(args.repeats):
                for tool in ("callgrind", "dhat"):
                    values, in_batch = run_row(tree, exe, row, scratch, tool)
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


def metric_status(a: list[int], b: list[int]) -> str:
    if len(set(a)) != 1 or len(set(b)) != 1:
        return "unstable"
    return "same" if a[0] == b[0] else "moved"


def compare(cells: list[dict[str, Any]], base: str, head: str, benches: list[str], claimed: list[str]) -> dict[str, Any]:
    """`stage1.json` from the cells: every row's counts on both sides, the moved rows, the
    unstable rows, the rows whose counts hold their setup, and every refusal."""
    refused: list[str] = []
    with_setup: set[str] = set()
    sides: dict[str, dict[str, dict[str, list[int]]]] = {side: {} for side in SIDES}
    tools: dict[str, set[str]] = {"rustc": set(), "valgrind": set()}
    for bench in benches:
        for side in SIDES:
            found = [c for c in cells if c["bench"] == bench and c["side"] == side]
            if len(found) != 1:
                refused.append(f"{bench} on {side}: {len(found)} cells, not one")
                continue
            cell = found[0]
            expected = base if side == "base" else head
            if cell.get("sha") != expected:
                refused.append(f"{bench} on {side}: read at {cell.get('sha')}, not {expected}")
            for key in tools:
                tools[key].add(str(cell.get(key)))
            for row, counts in cell["rows"].items():
                if row in sides[side]:
                    refused.append(f"{row} on {side}: read in two benches")
                    continue
                sides[side][row] = counts
            with_setup.update(cell.get("setup_counted", []))
    for key, seen in tools.items():
        if len(seen) > 1:
            refused.append(f"the cells were read with more than one {key}: {sorted(seen)}")

    rows: dict[str, Any] = {}
    moved: list[str] = []
    unstable: list[str] = []
    for row in sorted(set(sides["base"]) | set(sides["head"])):
        a = sides["base"].get(row)
        b = sides["head"].get(row)
        if a is None or b is None:
            refused.append(f"{row}: read on {'B' if a is None else 'A'} alone")
            continue
        status = {m: metric_status(a[m], b[m]) for m in METRICS}
        entry = {"base": a, "head": b, "status": status, "setup_counted": row in with_setup}
        rows[row] = entry
        if "moved" in status.values():
            moved.append(row)
        if "unstable" in status.values():
            unstable.append(row)
    return {
        "base": base,
        "head": head,
        "rustc": sorted(tools["rustc"]),
        "valgrind": sorted(tools["valgrind"]),
        "benches": benches,
        "excluded": EXCLUDED,
        "claimed": claimed,
        "moved": moved,
        "moved_unclaimed": [row for row in moved if row not in claimed],
        "unstable": unstable,
        "setup_counted": [row for row in rows if row in with_setup],
        "refused": refused,
        "verdict": "refused" if refused else "read",
        "rows": rows,
    }


def claimed_rows(text: str | None) -> list[str]:
    """The claimed row ids of the `rows` input, separated by `;` or a line break: a Criterion
    id holds spaces and commas (`Script Parsing/...`, `compute_sighash (5 inputs, 5 outputs)`),
    and no id of the tree holds a semicolon."""
    return [r.strip() for r in re.split(r"[;\n]", text or "") if r.strip()]


def cmd_compare(args: argparse.Namespace) -> int:
    claimed = claimed_rows(args.rows)
    benches = json.loads(args.benches)
    result = compare(read_cells(Path(args.cells)), args.base, args.head, benches, claimed)
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"rows read on both commits: {len(result['rows'])}; moved: {len(result['moved'])}; unstable: {len(result['unstable'])}")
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
        names = [m for m in METRICS if result["rows"][row]["status"][m] == "unstable"]
        print(f"UNSTABLE {row}: {', '.join(names)}")
    for reason in result["refused"]:
        print(f"::error::refused: {reason}")
    return 1 if result["refused"] else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    benches = sub.add_parser("benches")
    benches.add_argument("--tree", default=str(ROOT))
    benches.set_defaults(func=cmd_benches)

    measure = sub.add_parser("measure")
    measure.add_argument("--tree", required=True)
    measure.add_argument("--bench", required=True)
    measure.add_argument("--side", required=True, choices=SIDES)
    measure.add_argument("--sha", required=True)
    measure.add_argument("--repeats", type=int, default=2)
    measure.add_argument("--scratch", default=os.environ.get("RUNNER_TEMP", ".") + "/stage1-scratch")
    measure.add_argument("--output", required=True)
    measure.set_defaults(func=cmd_measure)

    comp = sub.add_parser("compare")
    comp.add_argument("--cells", required=True)
    comp.add_argument("--base", required=True)
    comp.add_argument("--head", required=True)
    comp.add_argument("--benches", required=True, help="the bench list the plan chose, as JSON")
    comp.add_argument("--rows", default="")
    comp.add_argument("--output", required=True)
    comp.set_defaults(func=cmd_compare)

    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    sys.exit(main())

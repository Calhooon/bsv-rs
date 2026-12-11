#!/usr/bin/env python3
"""One side of an A/B measured in N link layouts (#1346; `benches/README.md`, "Layouts").

    python3 -B tools/layouts/measure.py --layouts N --output DIR [bench-compare --measure arguments]

Runs `tools/bench-compare --measure --layout K --output DIR/layout-K` for K = 0 to N - 1, the
other arguments passed through (`--repo <A worktree>` for the base, `--only ID`, ...). Layout
0 is the tree's benches as cargo builds them. Layout K is the same objects relinked with the
order file `mkorder.py` draws from seed K over layout 0's binary: every bench binary built for
layout 0 gets its order file under `DIR/order-K`, the benches' sources are touched (their
modification time alone, no byte of the tree changes) so that cargo compiles those crates
alone again and relinks them, and `rustc_order.py`, the compiler wrapper, hands each its file.
The bench executables of a layout are the ones cargo names: after each measure, the
arguments its `cargo bench` was given (`DIR/layout-K/cargo.json`, written by `bench-compare`)
are given again to `cargo bench --no-run --message-format=json` in the same folder, with the
same target folder and compiler wrapper, and the `executable` member of each bench target's
artifact message is read, never a folder guessed (cargo writes them in a folder of its own
choice: `target/release/deps` before cargo 1.100, under `target/release/build` since). That
query builds nothing: an artifact it reports as not fresh, or an answer naming no bench
executable, is refused in words. Each layout's binaries are checked to differ from layout
0's, and kept under `DIR/bin`. A layout of a commit is so a function of its tree, the toolchain, the lockfile and K: the
scratch build in `CARGO_TARGET_DIR` (outside the checkout, as the tool asks) is all it makes,
and nothing of a layout is committed. Judge the two sides by
`bench-compare --layouts N --ab <A layout-0> <B layout-0> --ab <A layout-1> <B layout-1> ...`.
The order file is ld64's on macOS and lld's on x86_64 Linux, where rustc links with its own
lld (Rust 1.90 and later), so this runs on those two and refuses every other platform in
words. On every exit, the last layout measured
or a failure on the way, the benches' sources are touched once more, so that the next cargo
build in that target folder (a plain `--measure` among them) compiles the bench crates again
as cargo builds them and never times a relinked binary left in place. `-h` or `--help` prints
this text and writes nothing; an output folder that begins with `-` is refused, so a flag is
never taken for the folder to write.

Python 3.9 or later (the `python3` a macOS host ships); an older one is refused in words.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable, Iterator, NoReturn

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
LEAST_PYTHON = (3, 9)


def fail(message: str) -> NoReturn:
    sys.exit(f"measure.py: {message}")


def require_python() -> None:
    """Refuses, in words, a Python older than `LEAST_PYTHON`."""
    if sys.version_info < LEAST_PYTHON:
        fail("needs Python 3.9 or later")


def take(rest: list[str], option: str, what: str) -> str:
    """Removes `option` and its value from `rest` and returns the value; refuses a missing one."""
    at = rest.index(option)
    if at + 1 >= len(rest) or rest[at + 1].startswith("--"):
        fail(f"{option} needs {what}")
    value = rest[at + 1]
    del rest[at : at + 2]
    return value


def refuse_another_platform(system: str, machine: str) -> None:
    """Refuses, in words, a platform whose linker is given no order file here: macOS (ld64)
    and x86_64 Linux (rustc's own lld) are admitted."""
    if system == "darwin":
        return
    if system.startswith("linux") and machine in ("x86_64", "amd64"):
        return
    fail(
        f"the layouts are drawn with a linker's order file, ld64's on macOS or lld's on x86_64 "
        f"Linux; this is {system} on {machine}"
    )


def leave_as_built(tree: Path) -> None:
    """Touches the tree's bench sources, so that the next cargo build in the target folder
    compiles the bench crates again, without the order file, and replaces any relinked binary."""
    for source in sorted((tree / "benches").glob("*.rs")):
        os.utime(source)


CARGO_ARGS_FILE = "cargo.json"


def messages(lines: Iterable[str]) -> Iterator[dict[str, Any]]:
    """Cargo's JSON messages among `lines`: a line that opens with `{` and is no JSON object
    is refused in words, never a traceback; any other line is skipped."""
    for line in lines:
        if not line.startswith("{"):
            continue
        try:
            message = json.loads(line)
        except ValueError:
            fail(f"cargo answered a line that is no JSON message: {line[:80]!r}")
        if not isinstance(message, dict):
            fail(f"cargo answered a line that is no JSON message: {line[:80]!r}")
        yield message


def cargo_query(record: Path) -> list[str]:
    """The command that asks cargo where the benches of a measured build are: the arguments
    `bench-compare` gave `cargo bench` (read from `record`, a JSON array of strings) before
    their `--`, with `--no-run --message-format=json`."""
    try:
        args = json.loads(record.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        fail(f"cannot read the measured cargo arguments {record}: {error}")
    if not isinstance(args, list) or not args or args[0] != "bench" or not all(isinstance(a, str) for a in args):
        fail(f"{record} holds no `cargo bench` arguments")
    cut = args.index("--") if "--" in args else len(args)
    return ["cargo", *args[:cut], "--no-run", "--message-format=json"]


def bench_executables(lines: Iterable[str]) -> dict[str, Path]:
    """The bench executables cargo's JSON messages name, by bench target: the `executable`
    member of each `compiler-artifact` message whose target is a bench. A message of an
    artifact cargo built (not `fresh`) is refused: the query was to build nothing."""
    found: dict[str, Path] = {}
    for message in messages(lines):
        if message.get("reason") != "compiler-artifact":
            continue
        target = message.get("target") or {}
        if "bench" not in (target.get("kind") or []):
            continue
        name = target.get("name")
        if not message.get("fresh"):
            fail(f"cargo built the bench {name} again when asked where it is: "
                 "the query is not the build that was measured")
        executable = message.get("executable")
        if not name or not executable:
            continue
        found[name] = Path(executable)
    return found


def measured_executables(tree: Path, record: Path, env: dict[str, str], k: int) -> dict[str, Path]:
    """The bench executables of layout `k`, as cargo names them for the build just measured."""
    done = subprocess.run(
        cargo_query(record), cwd=tree, env=env, stdout=subprocess.PIPE, text=True, check=True
    )
    found = bench_executables((done.stdout or "").splitlines())
    if not found:
        fail(f"cargo named no bench executable for layout {k}")
    return found


def built_binary(lines: Iterable[str], name: str) -> Path | None:
    """The executable cargo's JSON messages name for the binary target `name`, if any."""
    found = None
    for message in messages(lines):
        target = message.get("target") or {}
        if (
            message.get("reason") == "compiler-artifact"
            and "bin" in (target.get("kind") or [])
            and target.get("name") == name
            and message.get("executable")
        ):
            found = Path(message["executable"])
    return found


def comparison_tool() -> Path:
    """Builds `tools/bench-compare` and gives its executable, as cargo names it."""
    done = subprocess.run(
        [
            "cargo", "build", "--locked", "--quiet", "--message-format=json",
            "--manifest-path", str(REPO / "tools/bench-compare/Cargo.toml"),
        ],
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    )
    tool = built_binary((done.stdout or "").splitlines(), "bench-compare")
    if tool is None:
        fail("cargo named no executable for tools/bench-compare")
    return tool


def main(argv: list[str]) -> None:
    require_python()
    if any(arg in ("-h", "--help") for arg in argv):
        print(__doc__)
        return
    if "--layouts" not in argv or "--output" not in argv:
        fail("usage: measure.py --layouts N --output DIR [bench-compare --measure arguments]")
    rest = list(argv)
    count = take(rest, "--layouts", "a count")
    try:
        n = int(count)
    except ValueError:
        fail(f"--layouts takes a count, not {count!r}")
    output = take(rest, "--output", "a folder")
    if output.startswith("-"):
        fail(f"the output folder {output!r} begins with `-`: a flag is no folder to write "
             f"(write ./{output} to mean a folder of that name)")
    out = Path(output).resolve()
    if n < 2:
        fail("--layouts counts from 2: one layout is a plain --measure")
    if out.exists():
        fail(f"{out} exists: a layout run writes a fresh folder")
    if "--layout" in rest or "--measure" in rest:
        fail("measure.py passes --measure and --layout itself")
    if "--repo" in rest:
        at = rest.index("--repo")
        if at + 1 >= len(rest) or rest[at + 1].startswith("--"):
            fail("--repo needs a folder")
        tree = Path(rest[at + 1]).resolve()
    else:
        tree = REPO
    refuse_another_platform(sys.platform, platform.machine().lower())
    if not os.environ.get("CARGO_TARGET_DIR"):
        fail("set CARGO_TARGET_DIR outside the checkout")
    out.mkdir(parents=True)
    (out / "bin").mkdir()
    tool = comparison_tool()
    # One target folder for the comparison tool (which resolves it against this folder) and
    # for the query run in the tree: a relative CARGO_TARGET_DIR is resolved here, once.
    env = dict(
        os.environ,
        CARGO_TARGET_DIR=str(Path(os.environ["CARGO_TARGET_DIR"]).resolve()),
        RUSTC_WRAPPER=str(HERE / "rustc_order.py"),
    )
    zero: dict[str, Path] = {}
    try:
        for k in range(n):
            orders = out / f"order-{k}"
            orders.mkdir()
            if k == 0:
                # Every bench relinked, so that layout 0's binaries are this run's and found.
                leave_as_built(tree)
            else:
                for name, binary in zero.items():
                    subprocess.run(
                        [sys.executable, "-B", str(HERE / "mkorder.py"), str(binary), str(k), str(orders / f"{name}.order")],
                        check=True,
                    )
                    source = tree / "benches" / f"{name}.rs"
                    if not source.is_file():
                        fail(f"no source {source} for the bench binary {name}")
                    os.utime(source)
            env["BSV_LAYOUT_ORDER_DIR"] = str(orders)
            command = [str(tool), "--measure", "--layout", str(k), "--output", str(out / f"layout-{k}"), *rest]
            subprocess.run(command, check=True, env=env)
            built = measured_executables(tree, out / f"layout-{k}" / CARGO_ARGS_FILE, env, k)
            if k == 0:
                for name, binary in built.items():
                    zero[name] = out / "bin" / f"{name}-L0"
                    shutil.copy2(binary, zero[name])
                continue
            for name, kept in zero.items():
                relinked = built.get(name)
                if relinked is None:
                    fail(f"layout {k} did not relink {name}")
                if relinked.read_bytes() == kept.read_bytes():
                    fail(f"layout {k} of {name} is layout 0's binary")
                shutil.copy2(relinked, out / "bin" / f"{name}-L{k}")
    finally:
        # Leave the target folder as cargo builds the tree: a later plain --measure there would
        # otherwise find the last layout's binaries fresh and time them.
        leave_as_built(tree)
    print(f"LAYOUTS {n} measured: {', '.join(str(out / f'layout-{k}' / 'run.json') for k in range(n))}")


if __name__ == "__main__":
    main(sys.argv[1:])

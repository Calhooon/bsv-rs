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
Each layout's binaries are checked to differ from layout 0's, and kept under `DIR/bin`. A
layout of a commit is so a function of its tree, the toolchain, the lockfile and K: the
scratch build in `CARGO_TARGET_DIR` (outside the checkout, as the tool asks) is all it makes,
and nothing of a layout is committed. Judge the two sides by
`bench-compare --layouts N --ab <A layout-0> <B layout-0> --ab <A layout-1> <B layout-1> ...`.
The order file is ld64's, so this runs on macOS alone. On every exit, the last layout measured
or a failure on the way, the benches' sources are touched once more, so that the next cargo
build in that target folder (a plain `--measure` among them) compiles the bench crates again
as cargo builds them and never times a relinked binary left in place. `-h` or `--help` prints
this text and writes nothing; an output folder that begins with `-` is refused, so a flag is
never taken for the folder to write.

Python 3.9 or later (the `python3` a macOS host ships); an older one is refused in words.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import NoReturn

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


def leave_as_built(tree: Path) -> None:
    """Touches the tree's bench sources, so that the next cargo build in the target folder
    compiles the bench crates again, without the order file, and replaces any relinked binary."""
    for source in sorted((tree / "benches").glob("*.rs")):
        os.utime(source)


def bench_binaries(target: Path, since: float) -> dict[str, Path]:
    """The bench executables cargo wrote since `since`, by crate name: the newest of each."""
    found: dict[str, Path] = {}
    deps = target / "release" / "deps"
    if not deps.is_dir():
        return found
    for path in deps.iterdir():
        name, _, tag = path.name.rpartition("-")
        if not name or len(tag) != 16 or "." in path.name or not path.is_file():
            continue
        if not os.access(path, os.X_OK) or path.stat().st_mtime < since:
            continue
        if name not in found or path.stat().st_mtime > found[name].stat().st_mtime:
            found[name] = path
    return found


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
    if sys.platform != "darwin":
        fail("the layouts are drawn with ld64's order file: run on macOS")
    target_text = os.environ.get("CARGO_TARGET_DIR")
    if not target_text:
        fail("set CARGO_TARGET_DIR outside the checkout")
    target = Path(str(target_text)).resolve()
    out.mkdir(parents=True)
    (out / "bin").mkdir()
    subprocess.run(
        ["cargo", "build", "--locked", "--quiet", "--manifest-path", str(REPO / "tools/bench-compare/Cargo.toml")],
        check=True,
    )
    tool = target / "debug" / "bench-compare"
    env = dict(os.environ, RUSTC_WRAPPER=str(HERE / "rustc_order.py"))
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
            since = time.time() - 1
            command = [str(tool), "--measure", "--layout", str(k), "--output", str(out / f"layout-{k}"), *rest]
            subprocess.run(command, check=True, env=env)
            built = bench_binaries(target, since)
            if k == 0:
                if not built:
                    fail("layout 0 built no bench binary")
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

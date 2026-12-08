#!/usr/bin/env python3
"""The crate's package stays under the registry's upload limit (#1458).

crates.io refuses an upload larger than `REGISTRY_LIMIT` bytes (10 MiB: `max upload size is:
10485760`, its answer to a package past it). The gate holds the package, the compressed
`.crate` file as `cargo package` writes it, at most `CEILING` bytes, a ceiling set below the
limit so that a change growing the package is red at its pull request and never at a tag's
upload.

    python3 -B .github/scripts/package_size.py check                 # build, then judge
    python3 -B .github/scripts/package_size.py check --crate <file>  # judge a package built

`check` without `--crate` measures the commit, never the workspace: it checks `HEAD` out
into a detached worktree in a temporary folder, builds the package there as cargo does (`cargo
package --no-verify --allow-dirty`, the verification build left to the jobs that run it, the
package written to the repository's own cargo target folder) and removes the worktree, so a
file the workspace holds and the commit does not (a checkout of another repository beside the
crate, a build output) is no part of what it measures, as it is no part of what a tag
publishes; with `--crate` it judges the file given (the release's checks judge the package they
publish). It prints one line, `<file>: <bytes> bytes, ceiling <ceiling> (<room> bytes under
it)`, and exits 0; over the ceiling it prints the excess and exits 1. Nothing is written inside
the repository's folder but cargo's own package. `test_package_size.py` holds the ceiling below
the limit, the gate red over it and green under it on a stand-in file, and, on a small
repository of its own, an untracked file out of the package, the package named by the commit's
manifest and the workspace's lockfile packaged; it never builds the crate.
"""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
# The registry's upload limit, in bytes.
REGISTRY_LIMIT = 10 * 1024 * 1024
# The gate's ceiling: 9.5 MiB, half a MiB of room below the limit.
CEILING = 9_961_472


def judge(path: Path, ceiling: int = CEILING) -> tuple[bool, str]:
    """Whether the package at `path` is at most `ceiling` bytes, and the line that says so."""
    size = path.stat().st_size
    if size > ceiling:
        return False, (f"{path}: {size} bytes, over the ceiling of {ceiling} by {size - ceiling} "
                       f"bytes (the registry refuses over {REGISTRY_LIMIT}); leave out of the "
                       f"package what a user of the crate does not build with (Cargo.toml's "
                       f"`exclude`)")
    return True, f"{path}: {size} bytes, ceiling {ceiling} ({ceiling - size} bytes under it)"


def built_package(root: Path) -> Path:
    """Build the package of the commit `HEAD` names and answer its path in cargo's target folder.

    The package is built from a clean worktree of `HEAD` in a temporary folder, never from the
    workspace: files a job leaves untracked in the checkout (a corpus checked out beside the
    crate) are no part of the package a tag publishes. The package's name and version are read
    from that worktree's manifest, the commit's, and the workspace's lockfile is copied into it
    (the crate's lockfile is not tracked)."""
    metadata = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=root, check=True, capture_output=True, text=True,
    )
    target = Path(json.loads(metadata.stdout)["target_directory"])
    with tempfile.TemporaryDirectory() as directory:
        tree = Path(directory) / "tree"
        subprocess.run(["git", "worktree", "add", "--quiet", "--detach", str(tree), "HEAD"],
                       cwd=root, check=True)
        try:
            # the lockfile is no part of the commit; cargo writes one into the package either
            # way, and the workspace's spares it a resolution of the dependencies
            lock = root / "Cargo.lock"
            if lock.is_file():
                shutil.copyfile(lock, tree / "Cargo.lock")
            # the package's name and version are the commit's manifest's, never the workspace's
            manifest = tomllib.loads((tree / "Cargo.toml").read_text(encoding="utf-8"))
            package = manifest["package"]
            subprocess.run(["cargo", "package", "--no-verify", "--allow-dirty",
                            "--target-dir", str(target)], cwd=tree, check=True)
        finally:
            subprocess.run(["git", "worktree", "remove", "--force", str(tree)],
                           cwd=root, check=True)
    return target / "package" / f"{package['name']}-{package['version']}.crate"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="judge the package's size against the ceiling")
    check.add_argument("--crate", type=Path, help="a package already built (default: build one)")
    args = parser.parse_args(argv)
    path = args.crate if args.crate is not None else built_package(ROOT)
    if not path.is_file():
        print(f"no package at {path}", file=sys.stderr)
        return 1
    ok, line = judge(path)
    print(line if ok else f"::error::{line}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

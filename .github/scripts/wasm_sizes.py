#!/usr/bin/env python3
"""Measure the wasm32 slices' release size as data (#96, its record).

The slices are `docs/wasm-budgets.json`: each a name and the feature set a wasm32 consumer
builds this crate with (`combined`, a step of `ci.yml`'s `checks`, and the seven cells of
`features.yml`'s `wasm32-slices`). The file holds no ceiling yet; a ceiling and the check
against it are a later step of #96.

A slice is measured as one artifact, built from this crate alone: the release `cdylib`

    cargo rustc --release --lib --crate-type cdylib --target wasm32-unknown-unknown \
        --no-default-features --features <slice> -- -C link-dead-code=yes -C opt-level=s

whose raw bytes and `gzip -9` bytes (the gzip format at level 9, no file name and no time in
its header, so the same module gives the same count) are written to `wasm-sizes.json` with
the commit and `rustc -V`. It is not a deployed size; with no exported function an optimized
link can drop most of the library, so whether it bounds what a Worker links is a later step of
#96.

    python3 -B .github/scripts/wasm_sizes.py names              # the slices, one a line
    python3 -B .github/scripts/wasm_sizes.py features <slice>   # its feature set
    python3 -B .github/scripts/wasm_sizes.py measure <slice> [--out <path>]
    python3 -B .github/scripts/wasm_sizes.py record <slice> <wasm> [--out <path>]

`measure` builds and records; `record` records a module already built (the unit tests' door).
Both print one line, `<slice>: <raw> bytes, <gzip> bytes gzip -9 (release cdylib, dead code
retained)`, and write the record when `--out` is given.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
BUDGETS = ROOT / "docs" / "wasm-budgets.json"
TARGET = "wasm32-unknown-unknown"
CRATE = "bsv_rs"
WASM_MAGIC = b"\0asm"
SCHEMA = 1


class SizeError(Exception):
    """A refusal of this script, printed as one line."""


def load_slices(path: Path = BUDGETS) -> list[dict]:
    """The slice table, checked: a list of `{name, features}`, names unique and non-empty."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise SizeError(f"{path}: {e}") from e
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise SizeError(f"{path}: expected an object with \"schema\": {SCHEMA}")
    slices = data.get("slices")
    if not isinstance(slices, list) or not slices:
        raise SizeError(f"{path}: \"slices\" is not a non-empty list")
    seen = set()
    for i, s in enumerate(slices):
        if not isinstance(s, dict) or set(s) != {"name", "features"}:
            raise SizeError(f"{path}: slice {i} is not an object of `name` and `features` alone")
        name, features = s["name"], s["features"]
        if not isinstance(name, str) or not name or not name.replace("-", "").isalnum():
            raise SizeError(f"{path}: slice {i} has no plain name")
        if name in seen:
            raise SizeError(f"{path}: slice `{name}` is named twice")
        seen.add(name)
        if (
            not isinstance(features, str)
            or not features
            or any(not f or not f.replace("-", "").isalnum() for f in features.split(","))
        ):
            raise SizeError(f"{path}: slice `{name}` has no comma-separated feature list")
    return slices


def slice_named(name: str, path: Path = BUDGETS) -> dict:
    for s in load_slices(path):
        if s["name"] == name:
            return s
    raise SizeError(f"{path}: no slice named `{name}`")


def build_command(features: str) -> list[str]:
    return [
        "cargo",
        "rustc",
        "--release",
        "--lib",
        "--crate-type",
        "cdylib",
        "--target",
        TARGET,
        "--no-default-features",
        "--features",
        features,
        "--message-format=json-render-diagnostics",
        "--",
        "-C",
        "link-dead-code=yes",
        "-C",
        "opt-level=s",
    ]


def sizes(module: bytes) -> tuple[int, int]:
    """The raw and `gzip -9` byte counts of a wasm module; anything else is refused."""
    if len(module) < 8 or module[:4] != WASM_MAGIC:
        raise SizeError("not a wasm module: no `\\0asm` header")
    packed = gzip.compress(module, compresslevel=9, mtime=0)
    return len(module), len(packed)


def record(slice_: dict, module: bytes, commit: str, rustc: str) -> dict:
    raw, packed = sizes(module)
    return {
        "schema": SCHEMA,
        "commit": commit,
        "rustc": rustc,
        "target": TARGET,
        "artifact": "release cdylib, -C link-dead-code=yes -C opt-level=s",
        "slices": [
            {
                "name": slice_["name"],
                "features": slice_["features"],
                "raw_bytes": raw,
                "gzip_bytes": packed,
            }
        ],
    }


def line(rec: dict) -> str:
    s = rec["slices"][0]
    return (
        f"{s['name']}: {s['raw_bytes']} bytes, {s['gzip_bytes']} bytes gzip -9 "
        "(release cdylib, dead code retained)"
    )


def commit_of() -> str:
    sha = os.environ.get("GITHUB_SHA")
    if sha:
        return sha
    out = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=False
    )
    if out.returncode != 0:
        raise SizeError(f"git rev-parse HEAD: {out.stderr.strip()}")
    return out.stdout.strip()


def rustc_version() -> str:
    out = subprocess.run(["rustc", "-V"], cwd=ROOT, capture_output=True, text=True, check=False)
    if out.returncode != 0:
        raise SizeError(f"rustc -V: {out.stderr.strip()}")
    return out.stdout.strip()


def artifact_of(messages: str) -> Path:
    """The `.wasm` cargo reports for this package's cdylib, from its JSON messages."""
    found = []
    for raw in messages.splitlines():
        try:
            msg = json.loads(raw)
        except ValueError:
            continue
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg.get("target") or {}
        if "cdylib" not in target.get("kind", []):
            continue
        if target.get("name") != CRATE:
            continue
        found += [f for f in msg.get("filenames", []) if f.endswith(".wasm")]
    if len(found) != 1:
        raise SizeError(f"cargo reported {len(found)} cdylib .wasm artifacts, expected one")
    return Path(found[0])


def measure(slice_: dict) -> dict:
    out = subprocess.run(
        build_command(slice_["features"]), cwd=ROOT, stdout=subprocess.PIPE, text=True, check=False
    )
    if out.returncode != 0:
        raise SizeError(f"the release cdylib of `{slice_['name']}` did not build")
    module = artifact_of(out.stdout).read_bytes()
    return record(slice_, module, commit_of(), rustc_version())


def write(rec: dict, out: str | None) -> None:
    print(line(rec))
    if out:
        path = Path(out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--budgets", default=str(BUDGETS), help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("names")
    features = sub.add_parser("features")
    features.add_argument("slice")
    measure_p = sub.add_parser("measure")
    measure_p.add_argument("slice")
    measure_p.add_argument("--out")
    record_p = sub.add_parser("record")
    record_p.add_argument("slice")
    record_p.add_argument("wasm")
    record_p.add_argument("--out")
    args = parser.parse_args(argv)
    budgets = Path(args.budgets)
    try:
        if args.command == "names":
            for s in load_slices(budgets):
                print(s["name"])
        elif args.command == "features":
            print(slice_named(args.slice, budgets)["features"])
        elif args.command == "measure":
            write(measure(slice_named(args.slice, budgets)), args.out)
        else:
            module = Path(args.wasm).read_bytes()
            write(record(slice_named(args.slice, budgets), module, commit_of(), rustc_version()), args.out)
    except (SizeError, OSError) as e:
        print(f"wasm_sizes: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

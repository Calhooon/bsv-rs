#!/usr/bin/env python3
"""The guards of a speed change, run on its two commits before it is measured (#1344).

`docs/SPEED-LOOP.md` asks every speed change to be green on four guards before its `KEEP`.
`.github/workflows/speed-guards.yml` runs them on a dispatch naming the two commits, A
(`base`) and B (`head`), and this script is its logic, read by the workflow's steps and by
`test_speed_guards.py` alone:

- `conformance`: the `vectors` step of the tree's own `ci.yml` (the ts-stack conformance
  corpus and the node's fixtures at the commits that `ci.yml` checks out, so the verdicts
  and error texts the tree pins), run on each commit;
- `node-oracle`: the node oracle's harness (`sibling_harness.py run`) over its nine corpora
  at the tree's own pin, judged against the tree's own column (`tests/sibling/column.json`),
  run on each commit;
- `fuzz`: the fuzz targets whose library the compiler builds differently on A and on B
  (`select_by_lists`), each for ten minutes on B, from its checked-in corpus;
- `mutation-probe`: the nightly's probe of a diff (`nightly.yml`, `probe_base` A and
  `probe_head` B), dispatched and waited for.

A guard's verdict is B's: a speed change is kept when the guards are green on B. A's outcome
is recorded beside it, for the reader. Every guard is in `guards.json`, the fuzz guard with an
empty target list when the diff reaches none; a guard whose cell is missing (its job never ran
to the step that writes it) is red, never passed over.

B is never judged against a pin B itself moves: the plan reads each commit's pins (the corpus
and fixture commits, the fixture list and the `vectors` step of its `ci.yml`, the files under
`tests/vectors/` and the `tests/conformance_*` files; the node oracle's `tests/sibling/PIN` and
`tests/sibling/column.json`), and a guard whose pins differ between A and B is red, naming
them. A speed change moves no pin; a pair that must move one is measured after the pin has
landed on its own.

The plan reads the fuzz targets, the nightly's settings and the manifest from B's tree
(`--root`, a worktree of B) and the pins from both trees (`--base-tree`, a worktree of A); the
scripts that judge are always the dispatched commit's.

A fuzz target is left out only when the compiler builds the same library for it on A and on B.
For each sanitizer and feature set the nightly builds a target with, the plan asks the compiler
for the files it reads to build the library (`library_list`: dep-info, with the features cargo
resolves in the fuzz crate's graph and the `cfg` flags of the fuzz build), on A's tree and on
B's. A target runs when its set's two lists differ, when a changed file is in either, when
either names a file outside the tree (a generated one), or when a changed path reaches every
build (`EVERY_TARGET`: the manifests, the build script, the toolchain, `fuzz/`); a list that
cannot be made, or a set with no list, runs every target. A file read through `include_str!`
or `include_bytes!` is in the list as a source is. Removing a flag's `cfg` changes a file every
list names, so every target runs then.

The probe's guard reads that the nightly's probe ran to its end with its evidence whole (the
run's conclusion `success`); a probe of a diff is red on a mutant its confirmations left alive,
so the guard is too; it is no clean mutation pass of the tree: it judges the mutants on the
diff's lines alone, and its run, linked from `guards.json`, is read before the `KEEP`.

    python3 -B .github/scripts/speed_guards.py plan --base <sha> --head <sha> --output <dir>
        [--root <B's tree>] --base-tree <A's tree>
    python3 -B .github/scripts/speed_guards.py reach --base <sha> --head <sha> --output <file>
        [--root <tree>] [--every] [--shard <k> --shards <n>]
    python3 -B .github/scripts/speed_guards.py pins --ci <ci.yml>
    python3 -B .github/scripts/speed_guards.py vectors-step --ci <ci.yml> --output <file>
    python3 -B .github/scripts/speed_guards.py cell --guard <g> --side <base|head> --sha <sha>
        --outcome <outcome> --output <file> [--detail <key>=<value> ...]
    python3 -B .github/scripts/speed_guards.py verdict --cells <dir> --plan <plan.json>
        --rows <text> --output <guards.json>

`plan` writes `plan.json` (with each commit's pins and the guards whose pins differ, the targets
to fuzz and the ones left out, each with its reasons, also printed on stderr) and prints
the workflow's outputs (`key=value`, one a line): the fuzz matrix, its count and the fuzz
toolchain and tool versions read from B's `nightly.yml`. `pins` prints the corpus and fixture
commits of a `ci.yml` and, as a multi-line output, its node fixture list.
`verdict` writes `guards.json` and exits 1 naming each red guard, 0 when every guard is green.
`reach` is the selection by paths (`select_targets`), read by `ci.yml`'s corpus replay (`fuzz corpus replay`)
on a pull request and a group of the merge queue: it writes the targets the diff reaches, each
with the nightly's sanitizer and features (every target with `--every`, a run on main), and
prints their count, the toolchain and cargo-fuzz's version. With `--shard k --shards n` it writes
and counts the targets of shard k alone (`fuzz_shards`: a set of one sanitizer and one feature
set is replayed by one shard, so the library is built once for it), and prints the count of
every shard beside it (`fuzz_reached`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any

# The modules beside this file are found in its own folder, searched ahead of every other,
# also under `python3 -I`, which leaves a script's folder off the import path. That folder is
# trusted: it is the checkout this script was fetched in and run from, never a tree it is
# pointed at to read or measure.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cli_paths  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]

# The four guards, in the order `guards.json` lists them.
GUARDS = ("conformance", "node-oracle", "fuzz", "mutation-probe")
# The guards run on both commits; the others on B alone (the fuzz targets) or on the pair
# (the probe reads the diff from A to B).
BOTH_SIDES = ("conformance", "node-oracle")
SIDES = ("base", "head")

SHA = re.compile(r"^[0-9a-f]{40}$")

# What the probe's guard reads, written into its entry of `guards.json`: never a clean pass.
# The shards of `ci.yml`'s corpus replay (`fuzz-corpus-shards`), whose build cache a guard's fuzz
# job restores by its target's shard (`fuzz_shards`).
REPLAY_SHARDS = 3

PROBE_READS = (
    "the nightly's probe of A to B ran to its end with its evidence whole and no mutant of the diff left alive "
    "(its run concluded success); this is no clean mutation pass of the tree: it judges the diff's lines alone, "
    "and its run is read before the KEEP"
)


# --- the fuzz targets a diff reaches -------------------------------------------------------


def manifest_modules(manifest: str, root: Path) -> dict[str, list[str]]:
    """The crate's modules and the modules each may use, from `Cargo.toml`'s `[features]`:
    a feature whose name is a directory under `src/` is a module, and its members that are
    modules are the modules it stands on (`transaction = ["script", "block", ...]`)."""
    table: dict[str, list[str]] = {}
    in_features = False
    for line in manifest.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_features = stripped == "[features]"
            continue
        if not in_features or "=" not in stripped or stripped.startswith("#"):
            continue
        name, value = stripped.split("=", 1)
        table[name.strip()] = re.findall(r'"([^"]+)"', value)
    modules = {n for n in table if (root / "src" / n).is_dir()}
    return {n: [m for m in table[n] if m in modules] for n in sorted(modules)}


def closure(modules: dict[str, list[str]], named: set[str]) -> set[str]:
    """Every module the named modules may use, the named included."""
    out: set[str] = set()
    todo = sorted(named)
    while todo:
        name = todo.pop()
        if name in out or name not in modules:
            continue
        out.add(name)
        todo.extend(modules[name])
    return out


def target_files(target: str, fuzz_dir: Path) -> list[str]:
    """A target's own files, relative to the repository: its source and every file its module
    declarations reach (`#[path = "..."] mod x;` and `mod x;`, read as rustc reads them: a
    file's `mod x;` is `x.rs` or `x/mod.rs` beside a crate root or a `mod.rs`)."""
    root = fuzz_dir.parents[1]
    files: list[str] = []
    todo = [fuzz_dir / f"{target}.rs"]
    while todo:
        source = todo.pop(0)
        rel = source.relative_to(root).as_posix()
        if rel in files:
            continue
        files.append(rel)
        text = source.read_text(encoding="utf-8")
        here = source.parent
        pathed: set[str] = set()
        for match in re.finditer(r'#\[path\s*=\s*"([^"]+)"\]\s*(?:pub\s+)?mod\s+(\w+)\s*;', text):
            todo.append(Path(os.path.normpath(here / match.group(1))))
            pathed.add(match.group(2))
        for match in re.finditer(r"^\s*(?:pub\s+)?mod\s+(\w+)\s*;", text, flags=re.MULTILINE):
            name = match.group(1)
            if name in pathed:
                continue
            for candidate in (here / f"{name}.rs", here / name / "mod.rs"):
                if candidate.is_file():
                    todo.append(candidate)
                    break
    return files


def target_modules(target: str, fuzz_dir: Path, modules: dict[str, list[str]], root: Path) -> set[str]:
    """The crate modules a target names in its own files (a path segment `<module>::`), and
    every module those may use."""
    named: set[str] = set()
    for rel in target_files(target, fuzz_dir):
        text = (root / rel).read_text(encoding="utf-8")
        for name in modules:
            if re.search(rf"\b{re.escape(name)}::", text):
                named.add(name)
    return closure(modules, named)


def select_targets(
    paths: list[str], targets: list[str], root: Path
) -> dict[str, list[str]]:
    """The targets the changed `paths` reach, each with the paths that reach it:

    - a target's own file (`target_files`) or its corpus folder reaches that target;
    - `fuzz/Cargo.toml`, the crate's `Cargo.toml` and `build.rs` reach every target;
    - a file of a module (`src/<module>/...` or `src/<module>.rs`) reaches every target whose
      modules (`target_modules`) hold it;
    - any other file under `src/` (the crate root, `src/util/`, `src/error.rs`, ...) is read by
      every module, so it reaches every target;
    - nothing else reaches a target (documents, a module's guide under `src/` among them,
      tests, benches, workflows)."""
    fuzz_dir = root / "fuzz" / "fuzz_targets"
    modules = manifest_modules((root / "Cargo.toml").read_text(encoding="utf-8"), root)
    own = {t: target_files(t, fuzz_dir) for t in targets}
    reach = {t: target_modules(t, fuzz_dir, modules, root) for t in targets}
    chosen: dict[str, list[str]] = {}

    def add(target: str, path: str) -> None:
        chosen.setdefault(target, [])
        if path not in chosen[target]:
            chosen[target].append(path)

    for path in paths:
        if path in ("fuzz/Cargo.toml", "Cargo.toml", "build.rs"):
            for t in targets:
                add(t, path)
            continue
        if path.startswith("fuzz/"):
            for t in targets:
                if path in own[t]:
                    add(t, path)
                if path.startswith(f"fuzz/corpus/{t}/"):
                    add(t, path)
            continue
        if not path.startswith("src/") or path.endswith(".md"):
            continue
        parts = path.split("/")
        module = None
        if len(parts) > 2 and parts[1] in modules:
            module = parts[1]
        elif len(parts) == 2 and parts[1].endswith(".rs") and parts[1][:-3] in modules:
            module = parts[1][:-3]
        for t in targets:
            if module is None or module in reach[t]:
                add(t, path)
    return {t: chosen[t] for t in targets if t in chosen}


# --- what nightly.yml says of each target --------------------------------------------------


def job_text(workflow: str, job: str) -> str:
    """A job's lines of a workflow: from `  <job>:` to the next key at two spaces."""
    lines = workflow.splitlines()
    try:
        start = lines.index(f"  {job}:")
    except ValueError:
        raise SystemExit(f"speed_guards: no job `{job}` in the workflow")
    end = len(lines)
    for i in range(start + 1, len(lines)):
        if re.match(r"^  [A-Za-z0-9_-]+:", lines[i]):
            end = i
            break
    return "\n".join(lines[start:end])


def fuzz_settings(nightly: str) -> dict[str, Any]:
    """The nightly's fuzz job: its targets, each one's sanitizer and features (its `include:`
    entries over the defaults `address` and `shipped`), the toolchain and cargo-fuzz's
    version, so the guard fuzzes a target as the night does."""
    job = job_text(nightly, "fuzz")
    targets: list[str] = []
    include: dict[str, dict[str, str]] = {}
    section = None
    current = None
    for line in job.splitlines():
        stripped = line.strip()
        if stripped == "target:":
            section = "targets"
            continue
        if stripped == "include:":
            section = "include"
            continue
        if stripped.startswith("#"):
            continue
        if section == "targets":
            match = re.match(r"^- (fuzz_\w+)$", stripped)
            if match:
                targets.append(match.group(1))
                continue
            section = None
        if section == "include":
            match = re.match(r"^- target: (fuzz_\w+)$", stripped)
            if match:
                current = match.group(1)
                include[current] = {}
                continue
            match = re.match(r"^(sanitizer|features): (\S+)$", stripped)
            if match and current:
                include[current][match.group(1)] = match.group(2)
                continue
            if stripped and not stripped.startswith("- "):
                section = None

    def env(name: str) -> str:
        match = re.search(rf"^  {name}: (\S+)$", nightly, flags=re.MULTILINE)
        if not match:
            raise SystemExit(f"speed_guards: nightly.yml sets no {name}")
        return match.group(1)

    if not targets:
        raise SystemExit("speed_guards: nightly.yml's fuzz job lists no target")
    unknown = sorted(set(include) - set(targets))
    if unknown:
        raise SystemExit(f"speed_guards: nightly.yml's fuzz include names no target of its list: {unknown}")
    return {
        "targets": targets,
        "include": include,
        "toolchain": env("FUZZ_TOOLCHAIN"),
        "cargo_fuzz": env("CARGO_FUZZ_VERSION"),
    }


def changed_paths(base: str, head: str, root: Path) -> list[str]:
    """The files that differ between the two commits (renames read as a removal and an
    addition, so both names count), each name as the tree spells it (NUL-separated, so git
    quotes no name that holds a space or a character outside ASCII)."""
    out = subprocess.run(
        ["git", "-C", str(root), "diff", "--name-only", "--no-renames", "-z", base, head],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return sorted(name for name in out.split("\0") if name)


def target_set(settings: dict[str, Any], target: str) -> tuple[str, str]:
    """The sanitizer and the features the nightly builds `target` with (its `include:` entry
    over the defaults `address` and `shipped`)."""
    entry = settings["include"].get(target, {})
    return entry.get("sanitizer", "address"), entry.get("features", "shipped")


def reached_targets(paths: list[str], root: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The fuzz targets the changed `paths` reach (`select_targets`), each with the sanitizer
    and features the nightly builds it with and at most five of the paths that reach it, and
    the nightly's settings, all read from the tree at `root`."""
    settings = fuzz_settings((root / ".github" / "workflows" / "nightly.yml").read_text(encoding="utf-8"))
    chosen = select_targets(paths, settings["targets"], root)
    matrix = []
    for target, reasons in chosen.items():
        sanitizer, features = target_set(settings, target)
        matrix.append({"target": target, "sanitizer": sanitizer, "features": features, "reached_by": reasons[:5]})
    return matrix, settings


def fuzz_shards(settings: dict[str, Any], shards: int) -> dict[tuple[str, str], int]:
    """The shard (1 to `shards`) that replays each set of the nightly's targets, a set being one
    sanitizer and one feature set: each set's library is built once, so a set is never split.
    The set with the most targets (ties by name) has shard 1 alone, its library's build and the
    most targets' builds and replays; the other sets are dealt in turn over shards 2 to
    `shards`, each to one. Read from every target the nightly fuzzes, never from the ones a
    change reaches, so a set has the same shard on every change and that shard's cache, saved
    by a run on main, holds its build."""
    if shards < 1:
        raise ValueError(f"{shards} shards: there must be one at least")
    counts: dict[tuple[str, str], int] = {}
    for target in settings["targets"]:
        key = target_set(settings, target)
        counts[key] = counts.get(key, 0) + 1
    order = sorted(counts, key=lambda key: (-counts[key], key))
    if shards == 1:
        return {key: 1 for key in order}
    return {key: 1 if i == 0 else 2 + (i - 1) % (shards - 1) for i, key in enumerate(order)}


# --- the library each fuzz target is built with, as the compiler reads it ------------------

# The package whose library the fuzz targets build, by its name in the fuzz crate's graph.
PACKAGE = "bsv-rs"

# The changed paths that reach the build of every target whatever the compiler's lists say:
# the manifests and the lockfile (the library's dependencies and features), the build script
# (and so any file it generates), the toolchain files and cargo's configuration (the flags and
# the compiler), and B's `nightly.yml` (each target's toolchain, sanitizer and features). Every
# path under `fuzz/` does too (the fuzz crate, its manifest and the targets' own sources),
# except a target's own corpus folder, which reaches that target alone.
EVERY_TARGET = (
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    "rust-toolchain",
    "rust-toolchain.toml",
    ".cargo/config",
    ".cargo/config.toml",
    ".github/workflows/nightly.yml",
)
EVERY_TARGET_UNDER = ("fuzz/",)

# How long one of the compiler's reads may take before its list counts as not made.
LIST_TIMEOUT = 600


def set_key(sanitizer: str, features: str) -> str:
    """The name of a build set, one sanitizer and one feature set of the fuzz crate."""
    return f"{sanitizer}/{features}"


def build_sets(settings: dict[str, Any]) -> list[tuple[str, str]]:
    """Every distinct sanitizer and feature set the nightly builds a target with."""
    return sorted({target_set(settings, target) for target in settings["targets"]})


def cfg_flags(sanitizer: str) -> list[str]:
    """The flags of `cargo fuzz build -O -s <sanitizer>` (the fuzz job's command, cargo-fuzz
    0.13) that set a `cfg` the library may read: `--cfg fuzzing`, the sanitizer's
    `-Zsanitizer` (none for `none`), and debug assertions off (`-O` without `-a`)."""
    flags = ["--cfg", "fuzzing", "-C", "debug-assertions=off"]
    if sanitizer != "none":
        flags.append(f"-Zsanitizer={sanitizer}")
    return flags


def parse_dep_info(text: str, tree: Path) -> list[str]:
    """The files a dep-info file names, each relative to `tree` when it lies inside it and
    absolute when it does not (a generated file under the build's `OUT_DIR`, a file outside the
    checkout), and each environment variable the library reads at build time as `env:K=V`.
    rustc writes one rule a file it read (`<path>:`, a space escaped `\\ `); the first rule,
    the output's, is not one of them."""
    out: set[str] = set()
    rules = 0
    for line in text.splitlines():
        if line.startswith("# env-dep:"):
            out.add("env:" + line[len("# env-dep:") :])
            continue
        if not line.strip() or line.startswith("#"):
            continue
        rules += 1
        if rules == 1 or not line.endswith(":"):
            continue
        path = Path(line[:-1].replace("\\ ", " "))
        full = path if path.is_absolute() else tree / path
        full = Path(os.path.normpath(full))
        try:
            out.add(full.relative_to(Path(os.path.normpath(tree.resolve()))).as_posix())
        except ValueError:
            try:
                out.add(full.relative_to(Path(os.path.normpath(tree))).as_posix())
            except ValueError:
                out.add(full.as_posix())
    return sorted(out)


def build_script_entries(messages: str) -> list[str] | None:
    """What the library's build script hands the compiler, from cargo's JSON messages (its
    `build-script-executed` message for the package): each `cfg` and environment variable it
    sets, as `build-script:cfg=...` and `build-script:env=...`, so a list differs when they do;
    and, when it links a native library or names a link path, the entry
    `/build-script/links native code`, a file outside the tree, since what it compiles is no
    file of the list (its set then runs on every change). The files the script reads are no
    file of the list: it reaches the library only through these, through a file it generates
    (named in the dep-info outside the tree) or by failing (a list not made). None when cargo
    reported no run of the package's build script."""
    out: list[str] | None = None
    for line in messages.splitlines():
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if not isinstance(message, dict) or message.get("reason") != "build-script-executed":
            continue
        if not re.search(rf"(^|[#/]){re.escape(PACKAGE)}([@# ]|$)", str(message.get("package_id", ""))):
            continue
        out = out or []
        out += [f"build-script:cfg={c}" for c in message.get("cfgs") or []]
        out += [f"build-script:env={k}={v}" for k, v in message.get("env") or []]
        if message.get("linked_libs") or message.get("linked_paths"):
            out.append("/build-script/links native code")
    return out


def library_list(
    tree: Path, toolchain: str, sanitizer: str, features: str, target_dir: Path, scratch: Path
) -> list[str] | str:
    """The files the compiler reads to build the library of `tree` for one build set, or the
    reason the list could not be made. Cargo names the library's features as the fuzz crate's
    graph resolves them for `--features <features>` (`cargo tree`), and rustc writes the files
    it read for those features and the fuzz build's `cfg` flags (`cfg_flags`) as dep-info. A
    lint is capped at a warning, since no lint changes which files are read; an error of the
    compiler is a list not made."""
    env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS")}
    env["CARGO_TARGET_DIR"] = str(target_dir)
    tc = f"+{toolchain}"

    def run(cmd: list[str]) -> subprocess.CompletedProcess[str] | str:
        try:
            done = subprocess.run(cmd, cwd=tree, env=env, capture_output=True, text=True, timeout=LIST_TIMEOUT)
        except (OSError, subprocess.TimeoutExpired) as error:
            return f"{' '.join(cmd[:3])}: {error}"
        if done.returncode != 0:
            tail = " ".join(done.stderr.strip().splitlines()[-3:])
            return f"{' '.join(cmd[:3])} exited {done.returncode}: {tail}"
        return done

    tree_out = run(
        ["cargo", tc, "tree", "--manifest-path", "fuzz/Cargo.toml", "--features", features,
         "-e", "normal,build", "-i", PACKAGE, "--prefix", "none", "--format", "{p}|{f}", "--depth", "0"]
    )
    if isinstance(tree_out, str):
        return tree_out
    lines = [line for line in tree_out.stdout.splitlines() if line.startswith(f"{PACKAGE} ")]
    if len(lines) != 1 or "|" not in lines[0]:
        return f"cargo tree named the library's features {len(lines)} times, not once"
    library_features = lines[0].split("|", 1)[1].strip()
    scratch.mkdir(parents=True, exist_ok=True)
    dep_info = scratch / f"{sanitizer}-{features}.d"
    if dep_info.exists():
        dep_info.unlink()
    built = run(
        ["cargo", tc, "rustc", "--lib", "--profile", "check", "--message-format=json", "--no-default-features",
         "--features", library_features, "--", f"--emit=dep-info={dep_info}", "--cap-lints", "warn",
         *cfg_flags(sanitizer)]
    )
    if isinstance(built, str):
        return built
    if not dep_info.is_file():
        return "rustc wrote no dep-info"
    files = parse_dep_info(dep_info.read_text(encoding="utf-8"), tree)
    if not any(f.startswith("src/") for f in files):
        return "the dep-info names no file under src/"
    script = build_script_entries(built.stdout)
    if script is None and (tree / "build.rs").is_file():
        return "cargo reported no run of the build script"
    return sorted(set(files) | set(script or []))


def compiler_lists(
    trees: dict[str, Path], settings: dict[str, Any], target_dir: Path, scratch: Path
) -> dict[str, dict[str, list[str] | str]]:
    """Each side's list (`library_list`) for every build set the nightly uses, keyed by side
    and by `set_key`."""
    lists: dict[str, dict[str, list[str] | str]] = {}
    for side, tree in trees.items():
        lists[side] = {}
        for sanitizer, features in build_sets(settings):
            started = time.monotonic()
            got = library_list(tree, settings["toolchain"], sanitizer, features, target_dir, scratch / side)
            seconds = time.monotonic() - started
            told = f"{len(got)} files" if isinstance(got, list) else f"not made: {got}"
            print(f"list {side} {set_key(sanitizer, features)}: {told} ({seconds:.1f} s)", file=sys.stderr)
            lists[side][set_key(sanitizer, features)] = got
    return lists


def select_by_lists(
    paths: list[str], settings: dict[str, Any], lists: dict[str, dict[str, list[str] | str]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The fuzz targets to run and the ones left out, each with its reasons. A target is left
    out only when the compiler builds the same library for it on A and on B: its build set's
    list made on both sides, the two lists equal, no changed path in them, no file in them
    outside the tree, and no changed path that reaches every build (`EVERY_TARGET`,
    `EVERY_TARGET_UNDER`). A list not made on either side, or a target whose set has no list,
    runs every target."""
    targets = settings["targets"]
    every: list[str] = []
    for path in paths:
        if path in EVERY_TARGET:
            every.append(f"{path} reaches the build of every target")
        elif path.startswith(EVERY_TARGET_UNDER):
            parts = path.split("/")
            if not (len(parts) > 3 and parts[1] == "corpus" and parts[2] in targets):
                every.append(f"{path} reaches the build of every target")
    for side, name in (("base", "A"), ("head", "B")):
        for key, got in sorted(lists.get(side, {}).items()):
            if isinstance(got, str):
                every.append(f"the list of {key} could not be made on {name} ({got}), so every target runs")
    for target in targets:
        key = set_key(*target_set(settings, target))
        for side, name in (("base", "A"), ("head", "B")):
            if key not in lists.get(side, {}):
                every.append(f"{target}'s set {key} has no list on {name}, so every target runs")
    chosen: list[dict[str, Any]] = []
    left: list[dict[str, Any]] = []
    for target in targets:
        sanitizer, features = target_set(settings, target)
        key = set_key(sanitizer, features)
        entry: dict[str, Any] = {"target": target, "sanitizer": sanitizer, "features": features}
        reasons = list(every)
        reasons += [f"{p} is its own corpus" for p in paths if p.startswith(f"fuzz/corpus/{target}/")]
        if not every:
            a, b = set(lists["base"][key]), set(lists["head"][key])
            outside = sorted(f for f in a | b if f.startswith("/"))
            if outside:
                reasons.append(f"the list of {key} names a file outside the tree ({outside[0]})")
            if a != b:
                moved = sorted(a ^ b)
                reasons.append(f"the list of {key} differs between A and B ({', '.join(moved[:3])})")
            reasons += [f"{p} is in the list of {key}" for p in paths if p in a | b]
        if reasons:
            entry["reached_by"] = reasons[:5]
            chosen.append(entry)
        else:
            entry["reason"] = f"the library is the same on A and B for this set ({key}) and no changed file is in its list"
            left.append(entry)
    return chosen, left


def make_plan(
    base: str,
    head: str,
    paths: list[str],
    root: Path,
    base_tree: Path,
    lists: dict[str, dict[str, list[str] | str]] | None = None,
    target_dir: Path | None = None,
) -> dict[str, Any]:
    """The plan of a pair: the fuzz targets whose library differs between A and B
    (`select_by_lists`, over the compiler's lists of `compiler_lists` made from `base_tree`, A's,
    and `root`, B's, unless `lists` are given), with the nightly's settings read from B's tree,
    and each commit's pins with the guards whose pins differ."""
    pins = {"base": tree_pins(base_tree), "head": tree_pins(root)}
    tested: set[str] = set()
    for tree in (base_tree, root):
        ci_path = tree / ".github" / "workflows" / "ci.yml"
        if ci_path.is_file():
            tested |= set(pinned_tests(ci_path.read_text(encoding="utf-8")))
    settings = fuzz_settings((root / ".github" / "workflows" / "nightly.yml").read_text(encoding="utf-8"))
    if lists is None:
        scratch = Path(tempfile.mkdtemp(prefix="speed-guards-lists-"))
        lists = compiler_lists({"base": base_tree, "head": root}, settings, target_dir or scratch / "target", scratch)
    matrix, left = select_by_lists(paths, settings, lists)
    shard_of = fuzz_shards(settings, REPLAY_SHARDS)
    for entry in matrix:
        entry["shard"] = shard_of[(entry["sanitizer"], entry["features"])]
    return {
        "base": base,
        "head": head,
        "paths": paths,
        "fuzz": matrix,
        "fuzz_left_out": left,
        "fuzz_toolchain": settings["toolchain"],
        "cargo_fuzz": settings["cargo_fuzz"],
        "pins": pins,
        "pins_differ": pin_differences(pins["base"], pins["head"], paths, tested),
    }


def cmd_plan(args: argparse.Namespace) -> int:
    for name, sha in (("base", args.base), ("head", args.head)):
        if not SHA.match(sha):
            print(f"speed_guards: {name} {sha!r} is not a full commit id", file=sys.stderr)
            return 2
    root = Path(args.root)
    paths = args.paths.split(",") if args.paths is not None else changed_paths(args.base, args.head, root)
    paths = [p for p in paths if p]
    lists = json.loads(Path(args.lists).read_text(encoding="utf-8")) if args.lists else None
    target_dir = Path(args.target_dir) if args.target_dir else None
    plan = make_plan(args.base, args.head, paths, root, Path(args.base_tree), lists, target_dir)
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    (out / "plan.json").write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    for entry in plan["fuzz"]:
        print(f"runs: {entry['target']} ({entry['sanitizer']}, {entry['features']}): {'; '.join(entry['reached_by'])}", file=sys.stderr)
    for entry in plan["fuzz_left_out"]:
        print(f"left out: {entry['target']} ({entry['sanitizer']}, {entry['features']}): {entry['reason']}", file=sys.stderr)
    print(f"fuzz: {len(plan['fuzz'])} run, {len(plan['fuzz_left_out'])} left out", file=sys.stderr)
    matrix = {"include": [{k: e[k] for k in ("target", "sanitizer", "features", "shard")} for e in plan["fuzz"]]}
    print(f"fuzz_matrix={json.dumps(matrix, separators=(',', ':'))}")
    print(f"fuzz_count={len(plan['fuzz'])}")
    print(f"fuzz_toolchain={plan['fuzz_toolchain']}")
    print(f"cargo_fuzz={plan['cargo_fuzz']}")
    return 0


# --- the conformance guard's inputs, read from the tree's own ci.yml -----------------------


def checkout_ref(ci: str, repository: str) -> str:
    """The `ref:` of the checkout step of `repository` in `ci.yml`: a full commit id, the one
    the tree's conformance tests were audited against."""
    match = re.search(
        rf"^\s+repository: {re.escape(repository)}\n\s+ref: ([0-9a-f]{{40}})$", ci, flags=re.MULTILINE
    )
    if not match:
        raise SystemExit(f"speed_guards: ci.yml checks out no {repository} at a full commit id")
    return match.group(1)


def cmd_pins(args: argparse.Namespace) -> int:
    ci = Path(args.ci).read_text(encoding="utf-8")
    print(f"ts_stack={checkout_ref(ci, 'bsv-blockchain/ts-stack')}")
    print(f"bitcoin_sv={checkout_ref(ci, 'bitcoin-sv/bitcoin-sv')}")
    print("node_fixtures<<SPEED_GUARDS_FIXTURES")
    for path in fixture_paths(ci):
        print(path)
    print("SPEED_GUARDS_FIXTURES")
    return 0


def vectors_step(ci: str) -> str:
    """The `run:` block of `ci.yml`'s step named `vectors`, its indentation removed."""
    lines = ci.splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == "- name: vectors"]
    if len(starts) != 1:
        raise SystemExit(f"speed_guards: ci.yml holds {len(starts)} steps named `vectors`, not one")
    start = starts[0]
    indent = len(lines[start]) - len(lines[start].lstrip())
    run_at = None
    for i in range(start + 1, len(lines)):
        line = lines[i]
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        if line.strip() == "run: |":
            run_at = i
            break
    if run_at is None:
        raise SystemExit("speed_guards: ci.yml's `vectors` step has no `run: |` block")
    body_indent = None
    body: list[str] = []
    for line in lines[run_at + 1 :]:
        if not line.strip():
            body.append("")
            continue
        width = len(line) - len(line.lstrip())
        if body_indent is None:
            body_indent = width
        if width < body_indent:
            break
        body.append(line[body_indent:])
    while body and not body[-1]:
        body.pop()
    if not any(line.startswith("cargo test") for line in body):
        raise SystemExit("speed_guards: ci.yml's `vectors` step runs no `cargo test`")
    return "\n".join(body) + "\n"


def fixture_paths(ci: str) -> list[str]:
    """The `sparse-checkout:` list of `ci.yml`'s checkout of the node's repository: the fixture
    and flag-source files the tree's `vectors` step reads."""
    lines = ci.splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == "repository: bitcoin-sv/bitcoin-sv"]
    if len(starts) != 1:
        raise SystemExit(f"speed_guards: ci.yml checks out bitcoin-sv/bitcoin-sv {len(starts)} times, not once")
    indent = len(lines[starts[0]]) - len(lines[starts[0]].lstrip())
    for i in range(starts[0] + 1, len(lines)):
        line = lines[i]
        if line.strip() and len(line) - len(line.lstrip()) < indent:
            break
        if line.strip() == "sparse-checkout: |":
            paths = []
            for item in lines[i + 1 :]:
                if not item.strip() or len(item) - len(item.lstrip()) <= indent:
                    break
                paths.append(item.strip())
            if paths:
                return paths
            break
    raise SystemExit("speed_guards: ci.yml's checkout of bitcoin-sv/bitcoin-sv names no fixture")


# The paths of a tree whose change moves what the conformance guard judges B against: the
# shared vectors and the files that pin the corpus's census and allowlists. Beside them every
# test file the commit's own `vectors` step runs (`pinned_tests`).
CONFORMANCE_PINNED = ("tests/vectors/", "tests/conformance_")


def pinned_tests(ci: str) -> list[str]:
    """The test files the tree's `vectors` step runs, `tests/<name>.rs`: a change to one moves
    what B is judged by. A `ci.yml` with no readable `vectors` step names none."""
    try:
        step = vectors_step(ci)
    except SystemExit:
        return []
    return sorted({f"tests/{name}.rs" for name in re.findall(r"--test\s+(\S+)", step)})


def tree_pins(tree: Path) -> dict[str, dict[str, str]]:
    """What a commit's guards are judged against, read from its tree: for `conformance` the
    commits its `ci.yml` checks the corpus and the fixtures out at, its fixture list and its
    `vectors` step (as a SHA-256); for `node-oracle` its `tests/sibling/PIN` and its column
    (as a SHA-256). A pin that cannot be read is held as the reason, so that it differs from a
    pin that can."""

    def read(rel: str) -> bytes | None:
        path = tree / rel
        return path.read_bytes() if path.is_file() else None

    def guarded(fn: Any) -> str:
        try:
            value: str = fn()
            return value
        except SystemExit as refusal:
            return f"unreadable: {refusal}"

    def digest(data: bytes | None) -> str:
        return "absent" if data is None else hashlib.sha256(data).hexdigest()

    ci_bytes = read(".github/workflows/ci.yml")
    ci = ci_bytes.decode("utf-8") if ci_bytes is not None else ""
    sibling = read("tests/sibling/PIN")
    return {
        "conformance": {
            "ts-stack corpus": guarded(lambda: checkout_ref(ci, "bsv-blockchain/ts-stack")),
            "node fixtures commit": guarded(lambda: checkout_ref(ci, "bitcoin-sv/bitcoin-sv")),
            "node fixture list": guarded(lambda: " ".join(fixture_paths(ci))),
            "vectors step": guarded(lambda: digest(vectors_step(ci).encode("utf-8"))),
        },
        "node-oracle": {
            "tests/sibling/PIN": "absent" if sibling is None else sibling.decode("utf-8", "replace").strip(),
            "tests/sibling/column.json": digest(read("tests/sibling/column.json")),
        },
    }


def pin_differences(
    base: dict[str, dict[str, str]],
    head: dict[str, dict[str, str]],
    paths: list[str],
    tested: set[str] | None = None,
) -> dict[str, list[str]]:
    """For each guard run on both commits, the pins that differ between A and B, by name: a
    value read from the two trees, and for `conformance` every changed path under
    `CONFORMANCE_PINNED` or in `tested`, the test files either commit's `vectors` step runs."""
    out: dict[str, list[str]] = {}
    for guard in BOTH_SIDES:
        names = [name for name in head[guard] if base[guard].get(name) != head[guard][name]]
        names += [name for name in base[guard] if name not in head[guard]]
        if guard == "conformance":
            names += [p for p in paths if p.startswith(CONFORMANCE_PINNED) or p in (tested or set())]
        out[guard] = names
    return out


def cmd_vectors_step(args: argparse.Namespace) -> int:
    script = vectors_step(Path(args.ci).read_text(encoding="utf-8"))
    Path(args.output).write_text("set -euo pipefail\n" + script, encoding="utf-8")
    return 0


# --- a guard's cell and the verdict -------------------------------------------------------


def cmd_cell(args: argparse.Namespace) -> int:
    if args.guard not in GUARDS:
        print(f"speed_guards: no guard {args.guard!r}", file=sys.stderr)
        return 2
    cell: dict[str, Any] = {"guard": args.guard, "side": args.side, "sha": args.sha, "outcome": args.outcome}
    for item in args.detail or []:
        key, _, value = item.partition("=")
        cell[key] = value
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(cell, indent=2) + "\n", encoding="utf-8")
    return 0


def read_cells(folder: Path) -> list[dict[str, Any]]:
    cells = []
    for path in sorted(folder.rglob("*.json")):
        cell = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(cell, dict) and cell.get("guard") in GUARDS:
            cells.append(cell)
    return cells


def judge(plan: dict[str, Any], cells: list[dict[str, Any]], rows: list[str]) -> dict[str, Any]:
    """Each guard's verdict from its cells: `pass` when every cell it needs on B is there and
    reads `success`, `fail` otherwise, with the reason."""

    def find(guard: str, side: str, target: str | None = None) -> dict[str, Any] | None:
        for cell in cells:
            if cell["guard"] == guard and cell["side"] == side and cell.get("target") == target:
                return cell
        return None

    guards: list[dict[str, Any]] = []
    for guard in BOTH_SIDES:
        entry: dict[str, Any] = {"guard": guard}
        for side in SIDES:
            cell = find(guard, side)
            entry[side] = cell["outcome"] if cell else "missing"
        moved = plan["pins_differ"][guard]
        entry["verdict"] = "pass" if entry["head"] == "success" and not moved else "fail"
        if moved:
            entry["reason"] = "the pins differ between A and B: " + ", ".join(moved)
        elif entry["verdict"] == "fail":
            entry["reason"] = f"on B ({plan['head']}): {entry['head']}"
        guards.append(entry)

    fuzz: dict[str, Any] = {"guard": "fuzz", "targets": []}
    red = []
    for item in plan["fuzz"]:
        cell = find("fuzz", "head", item["target"])
        outcome = cell["outcome"] if cell else "missing"
        fuzz["targets"].append({"target": item["target"], "outcome": outcome, "reached_by": item["reached_by"]})
        if outcome != "success":
            red.append(f"{item['target']}: {outcome}")
    fuzz["verdict"] = "fail" if red else "pass"
    # the targets the plan left out, each named with its reason, never silently missing
    fuzz["left_out"] = [
        {"target": item["target"], "reason": item["reason"]} for item in plan.get("fuzz_left_out", [])
    ]
    if red:
        fuzz["reason"] = "; ".join(red)
    elif not plan["fuzz"]:
        fuzz["reason"] = "the diff reaches no fuzz target"
    guards.append(fuzz)

    probe: dict[str, Any] = {"guard": "mutation-probe", "reads": PROBE_READS}
    cell = find("mutation-probe", "head")
    probe["outcome"] = cell["outcome"] if cell else "missing"
    for key in ("run", "url"):
        if cell and key in cell:
            probe[key] = cell[key]
    probe["verdict"] = "pass" if probe["outcome"] == "success" else "fail"
    if probe["verdict"] == "fail":
        probe["reason"] = f"the probe of A to B: {probe['outcome']}"
    guards.append(probe)

    red_guards = [g["guard"] for g in guards if g["verdict"] != "pass"]
    return {
        "base": plan["base"],
        "head": plan["head"],
        "rows": rows,
        "verdict": "fail" if red_guards else "pass",
        "red": red_guards,
        "guards": guards,
    }


def cmd_verdict(args: argparse.Namespace) -> int:
    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    rows = [r.strip() for r in re.split(r"[;\n]", args.rows or "") if r.strip()]
    result = judge(plan, read_cells(Path(args.cells)), rows)
    Path(args.output).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for guard in result["guards"]:
        line = f"{guard['guard']}: {guard['verdict']}"
        if "reason" in guard:
            line += f" ({guard['reason']})"
        if "reads" in guard:
            line += f"; it reads: {guard['reads']}"
        print(line)
        for item in guard.get("left_out", []):
            print(f"{guard['guard']}: left out {item['target']}: {item['reason']}")
    for guard in result["guards"]:
        if guard["verdict"] != "pass":
            print(f"::error::the guard {guard['guard']} is red: {guard.get('reason', '')}")
    return 1 if result["red"] else 0


def cmd_toolchain(args: argparse.Namespace) -> int:
    """The fuzz toolchain B's `nightly.yml` pins, which the plan's lists are made with."""
    print(fuzz_settings((Path(args.root) / ".github" / "workflows" / "nightly.yml").read_text(encoding="utf-8"))["toolchain"])
    return 0


def cmd_reach(args: argparse.Namespace) -> int:
    """The fuzz targets a change reaches, for the corpus replay of `ci.yml` (`fuzz corpus
    replay`): the selection by paths (`select_targets`), with no pins and no second tree."""
    for name, sha in (("base", args.base), ("head", args.head)):
        if not SHA.match(sha):
            print(f"speed_guards: {name} {sha!r} is not a full commit id", file=sys.stderr)
            return 2
    root = Path(args.root)
    paths = args.paths.split(",") if args.paths is not None else changed_paths(args.base, args.head, root)
    paths = [p for p in paths if p]
    if (args.shard is None) != (args.shards is None) or (
        args.shards is not None and not 1 <= args.shard <= args.shards
    ):
        print(f"speed_guards: --shard {args.shard} --shards {args.shards}: give both, the shard 1 to the count", file=sys.stderr)
        return 2
    matrix, settings = reached_targets(paths, root)
    if args.every:
        matrix = [
            {"target": target, "sanitizer": s, "features": f, "reached_by": ["--every"]}
            for target in settings["targets"]
            for s, f in [target_set(settings, target)]
        ]
    reach: dict[str, Any] = {"base": args.base, "head": args.head, "paths": paths}
    if args.shards is not None:
        shard_of = fuzz_shards(settings, args.shards)
        reach["shard"], reach["shards"], reach["reached"] = args.shard, args.shards, len(matrix)
        print(f"fuzz_reached={len(matrix)}")
        matrix = [e for e in matrix if shard_of[(e["sanitizer"], e["features"])] == args.shard]
    reach["fuzz"] = matrix
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(reach, indent=2) + "\n", encoding="utf-8")
    for entry in matrix:
        print(f"reached: {entry['target']} ({entry['sanitizer']}, {entry['features']}) by {', '.join(entry['reached_by'])}", file=sys.stderr)
    print(f"fuzz_count={len(matrix)}")
    print(f"fuzz_toolchain={settings['toolchain']}")
    print(f"cargo_fuzz={settings['cargo_fuzz']}")
    return 0



def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    plan = sub.add_parser("plan")
    plan.add_argument("--base", required=True)
    plan.add_argument("--head", required=True)
    plan.add_argument("--output", required=True, type=cli_paths.output_text)
    plan.add_argument("--root", default=str(ROOT), help="B's tree, which the fuzz targets and nightly.yml are read from")
    plan.add_argument("--base-tree", required=True, help="A's tree, which A's pins are read from")
    plan.add_argument("--paths", help="the changed paths, comma-separated (the tests' door; git's diff otherwise)")
    plan.add_argument("--lists", help="the compiler's lists as JSON, {side: {set: [file] or reason}} (the tests' door; made by cargo otherwise)")
    plan.add_argument("--target-dir", help="cargo's target folder for the lists (a folder of its own otherwise)")
    plan.set_defaults(func=cmd_plan)

    toolchain = sub.add_parser("toolchain")
    toolchain.add_argument("--root", default=str(ROOT), help="B's tree, whose nightly.yml pins the fuzz toolchain")
    toolchain.set_defaults(func=cmd_toolchain)

    reach = sub.add_parser("reach")
    reach.add_argument("--base", required=True)
    reach.add_argument("--head", required=True)
    reach.add_argument("--output", required=True, type=cli_paths.output_text, help="the reached targets' file")
    reach.add_argument("--root", default=str(ROOT), help="the tree the fuzz targets and nightly.yml are read from")
    reach.add_argument("--paths", help="the changed paths, comma-separated (the tests' door; git's diff otherwise)")
    reach.add_argument("--every", action="store_true", help="every target the nightly fuzzes, whatever the diff reaches (a run on main)")
    reach.add_argument("--shard", type=int, help="the shard whose targets are written, 1 to --shards (`fuzz_shards`)")
    reach.add_argument("--shards", type=int, help="the count of shards the reached targets are dealt over")
    reach.set_defaults(func=cmd_reach)

    pins = sub.add_parser("pins")
    pins.add_argument("--ci", required=True)
    pins.set_defaults(func=cmd_pins)

    vectors = sub.add_parser("vectors-step")
    vectors.add_argument("--ci", required=True)
    vectors.add_argument("--output", required=True, type=cli_paths.output_text)
    vectors.set_defaults(func=cmd_vectors_step)

    cell = sub.add_parser("cell")
    cell.add_argument("--guard", required=True)
    cell.add_argument("--side", required=True, choices=SIDES)
    cell.add_argument("--sha", required=True)
    cell.add_argument("--outcome", required=True)
    cell.add_argument("--output", required=True, type=cli_paths.output_text)
    cell.add_argument("--detail", action="append")
    cell.set_defaults(func=cmd_cell)

    verdict = sub.add_parser("verdict")
    verdict.add_argument("--cells", required=True)
    verdict.add_argument("--plan", required=True)
    verdict.add_argument("--rows", default="")
    verdict.add_argument("--output", required=True, type=cli_paths.output_text)
    verdict.set_defaults(func=cmd_verdict)

    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    sys.exit(main())

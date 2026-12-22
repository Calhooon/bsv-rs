#!/usr/bin/env python3
"""Run the six mutation surfaces and check complete per-file results (#81).

Since cut 7 a night mutates what the reach rule (`plan`) names since the last
complete run and carries every other figure with its run (docs/NIGHTLY.md).
"""

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
from fractions import Fraction
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
import zipfile

# The modules beside this file are found in its own folder, searched ahead of every other,
# also under `python3 -I`, which leaves a script's folder off the import path. That folder is
# trusted: it is the checkout this script was fetched in and run from, never a tree it is
# pointed at to read or measure.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cli_paths  # noqa: E402
import mutants_entries  # noqa: E402


# Each surface's globs. Its tests are no list of its own since #685: a measured file's
# are the integration targets the reach rule names for it (`selection`).
SURFACES = {
    "script": ["src/script/**/*.rs"],
    # #705: a file split off a measured file stays in its surface. Until then the BEEF
    # surface measured `beef*.rs` alone and the Merkle surface two named files, so the 13
    # files of `beef/`, the 11 of `beef_stream/` and the five Merkle siblings the splits
    # moved code into were in no set (`files_outside_sets` holds it since).
    "beef": ["src/transaction/beef*.rs", "src/transaction/beef/*.rs",
             "src/transaction/beef_stream/*.rs"],
    "merkle": ["src/transaction/merkle_*.rs"],
    "wire": ["src/wallet/wire/**/*.rs"],
    "substrates": ["src/wallet/substrates/**/*.rs"],
    # #907 line 4 measured five identity files (234 mutants: 209 caught, 15 unviable,
    # 4 timeouts, 6 missed, docs/lanes/fix-identity-buckets.md), each floored at its
    # measured score; since #705 the module's every file is in the set (one of them,
    # `contacts_actions.rs`, split off `contacts.rs`), the others held at GATE_FLOOR
    # until a run measures them.
    "identity": ["src/identity/*.rs"],
    # #514: the number type, the interpreter's arm over it (`num_int.rs`, left to this
    # surface by the script one, `SURFACE_EXCLUDES`, so one file is measured once) and
    # `BigNumber`'s engine on the number type, built with the differential doors
    # (`SURFACE_FEATURES`). The large form's engine (the design's steps L1 to L4) sits under `number/large/`, each
    # transform's field in a folder of its own; the unit tests build both transforms.
    "numbers": ["src/primitives/number/*.rs", "src/primitives/number/large/*.rs",
                "src/primitives/number/large/*/*.rs",
                "src/primitives/bignum_engine_int.rs", "src/script/spend/num_int.rs"],
}
# #514: a file a surface's globs name that another surface measures, by the surface.
SURFACE_EXCLUDES = {"script": ["src/script/spend/num_int.rs"]}
# #514: the surfaces whose files are judged by the library's unit tests alone: the number
# type's own tests, the interpreter's opcode arm against `num-bigint`'s, the oracle, and the
# engine's differential are unit tests.
LIB_ONLY_SURFACES = ("numbers",)
# #1183: what a surface's shards give cargo beside the workflow's environment, in every mode
# (a probe of a diff or of a file, the night's incremental pass, the complete run), since
# all four read one table of costs a surface. The number surface's tests run at opt-level 1:
# its unit tests are its whole cost, and one seeded sweep after another at opt-level 0 made a
# hung mutant cost three baselines of minutes (run 49652527968: 546 s a timeout, four of six
# shards stopped by their deadline). The variable moves the optimisation alone: the test
# profile keeps its debug assertions (cargo passes `-C debug-assertions=on` beside
# `-C opt-level=1`) and so its overflow checks, which rustc ties to them when no flag names
# them, so a mutant a test catches by an overflow or a debug assertion is caught alike, and
# no test the surface runs reads the level or a wall clock. It is set in the shard's
# environment, never in the probed head's `Cargo.toml`, so it reaches any head a run measures
# and nothing but the tool's builds and tests. Each shard's record names its level
# (`test_opt_level`), and a score refuses one surface's shards at two levels.
SURFACE_BUILD_ENVIRONMENT = {"numbers": {"CARGO_PROFILE_TEST_OPT_LEVEL": "1"}}
# The variable that sets the level, and the level of the test profile where it is unset.
TEST_OPT_LEVEL_VARIABLE = "CARGO_PROFILE_TEST_OPT_LEVEL"
TEST_OPT_LEVEL_DEFAULT = "0"
# #705: the paths a surface owns. Every `.rs` file whose path begins with one is in its
# surface's set, test-only (`is_test_only`) or a row of OUTSIDE_SETS with its reason:
# `files_outside_sets` lists the rest, and the scripts' tests refuse any, so a file a
# split moves out of a measured file cannot leave the measurement unseen.
SURFACE_HOMES = {
    "script": ["src/script/"],
    "beef": ["src/transaction/beef"],
    "merkle": ["src/transaction/merkle_"],
    "wire": ["src/wallet/wire/"],
    "substrates": ["src/wallet/substrates/"],
    "identity": ["src/identity/"],
    "numbers": ["src/primitives/number/", "src/primitives/bignum_engine_int.rs",
                "src/script/spend/num_int.rs"],
}
# A file of a surface's home that no set measures, and why: each holds no code a mutant
# can reach outside a test.
OUTSIDE_SETS = {
    "src/transaction/beef_stream/cursor_ranges_tests/coinbase.rs":
        "tests: a child module of the test-only `cursor_ranges_tests`",
    "src/transaction/beef_stream/cursor_ranges_tests/held.rs":
        "tests: a child module of the test-only `cursor_ranges_tests`",
}
# #1187: a probe of a diff measures every file under `src/` it changes. A file no surface
# names (outside every surface's home, not a test-only module) is measured in the probe's
# own shard, `rest`, which no complete run, night or record holds: SURFACES and their
# figures (COMPLETE_SHARDS, the rates, the floors) are the six surfaces' alone, so the
# complete run's matrix and cost are what they were. A `rest` file whose whole set holds no
# binary (no test names its module, its row or one of its items, and for a module the crate
# does not make public no test uses a module calling it) is refused by name, never
# measured against `--lib` alone; one whose stage one alone is empty runs `--lib` and then
# its set in stage two, as a surface's file does.
PROBE_REST = "rest"
# The rest's shard builds the Test Suite's word: the WebSocket transport is `websocket`'s,
# outside `full`, and under `full,http` alone its mutants would rewrite unbuilt text.
PROBE_REST_FEATURES = "full,http,websocket"
# The surfaces the 80 percent floor holds whatever the record says (#602).
GATE_SURFACES = ("script", "beef", "merkle")
# #602: 80 percent caught on the interpreter and the BEEF and Merkle readers,
# never lowered; elsewhere the floor is the ratchet's record, the measured value.
GATE_FLOOR = 80
FLOORS_RECORD = Path("docs/ratchets/tree.json")
ISSUE_PREFIX = "https://github.com/Calhooon/bsv-rs/issues/"
FULL_SHA = re.compile(r"[0-9a-f]{40}")
OUTCOMES = {
    "CaughtMutant": "caught", "MissedMutant": "missed",
    "Timeout": "timeout", "Unviable": "unviable",
}


def test_skips(surface):
    """Keep the relevant unit namespace and leave cost checks to the full gate."""
    if surface == PROBE_REST:
        # #1187: the rest spans every module, so no unit namespace is skipped; the
        # wall-clock bound and the Merkle randomized equivalence runs are left to the full
        # gate, as on every surface that keeps them.
        return ["the_whole_path_walks_a_wide_bump_in_linear_time",
                "transaction::merkle_path::linear_unit_tests::linear_root_equivalence_tests::"]

    def modules(path):
        return [name for name in re.findall(
            r"^(?:pub(?:\([^)]*\))? )?mod (\w+)\s*[;{]", Path(path).read_text(), re.MULTILINE)
                if name != "tests"]

    if surface == "numbers":
        # #514: the number type's unit tests are `primitives::number::`'s, its oracle's
        # `primitives::number_oracle::`'s and the opcode arms' `script::spend::num_int::`'s;
        # every other crate module's are skipped, as a surface
        # skips the modules outside its root.
        return sorted({f"{name}::" for name in modules("src/lib.rs")
                       if name not in ("primitives", "script")}
                      | {"the_whole_path_walks_a_wide_bump_in_linear_time"})
    root = {"script": "script", "beef": "transaction", "merkle": "transaction",
            "wire": "wallet", "substrates": "wallet", "identity": "identity"}[surface]
    # libtest's --skip matches anywhere in a test's name, so a crate-root module's
    # name must not be a substring of a kept module's path: `error::` would also
    # skip `script::evaluation_error::`'s tests (and `transaction::` skipped
    # `script::transaction::tests` until that module's removal, #843). A root
    # module whose name occurs inside the kept root's module
    # tree is expanded to its own submodules instead; a root module without tests
    # that collides is dropped. `skips_never_match_inside_the_kept_root` pins it.
    kept_tree = {f"{root}::{name}::" for name in modules(f"src/{root}/mod.rs")}
    skip = []
    for name in modules("src/lib.rs"):
        if name == root:
            continue
        if any(f"{name}::" in kept for kept in kept_tree):
            sub_path = Path(f"src/{name}/mod.rs")
            if sub_path.exists():
                skip += [f"{name}::{sub}::" for sub in modules(str(sub_path))
                         if not any(f"{name}::{sub}::" in kept for kept in kept_tree)]
            continue
        skip.append(f"{name}::")
    if surface in ("wire", "substrates", "merkle"):
        keep = {"wire": "wire", "substrates": "substrates", "merkle": "merkle_"}[surface]
        # The Merkle reader's tests live beside it too (`merkle_path_603_tests`,
        # #603): every module whose name starts with `merkle_` is kept (`merkle_node`
        # and the reader's siblings, measured since #705, among them).
        skip += [f"{root}::{name}::" for name in modules(f"src/{root}/mod.rs")
                 if not (name == keep or surface == "merkle" and name.startswith(keep))]
    if surface == "beef":
        skip.append("transaction::merkle_path::")
    # A wall-clock bound never counts as a caught mutant; since #685 `beef_stream` is in
    # every selection that reaches `transaction` (the script surface's among them).
    skip.append("the_whole_path_walks_a_wide_bump_in_linear_time")
    if surface == "merkle":
        # The three randomized equivalence runs are exercised by the full CI
        # library gate, not repeated for every mutation in the nightly loop.
        skip.append("transaction::merkle_path::linear_unit_tests::linear_root_equivalence_tests::")
    return sorted(set(skip))


def pattern_regex(pattern):
    """A surface's glob as a regular expression over a repository path: `**/` any run of
    directories, `*` any run of characters inside one name."""
    parts = re.split(r"(\*\*/|\*)", pattern)
    return re.compile("".join({"**/": "(?:[^/]+/)*", "*": "[^/]*"}.get(p, re.escape(p))
                              for p in parts) + r"\Z")


def in_surface(file, surface):
    """Whether `surface`'s globs name `file` and its exclusions do not (#514)."""
    return (any(pattern_regex(p).match(file) for p in SURFACES[surface])
            and not any(pattern_regex(p).match(file) for p in SURFACE_EXCLUDES.get(surface, ())))


def surface_of(file):
    """The surface whose globs name `file`, else None (test-only files included)."""
    return next((s for s in SURFACES if in_surface(file, s)), None)


def is_gate_path(file):
    """True for a file held at 80 percent whatever the record says (#602): a
    file of the interpreter's, the BEEF's or the Merkle surface's set (#602; every such file
    since #705, the files the splits moved out of them among them)."""
    return surface_of(file) in GATE_SURFACES


def files_outside_sets(root=Path(".")):
    """Every `.rs` file of a surface's home in no set, not test-only and not a row of
    OUTSIDE_SETS (#705): a split file that left its surface's measurement."""
    measured = measured_files(root)
    homes = [h for paths in SURFACE_HOMES.values() for h in paths]
    found = []
    for path in sorted(Path(root, "src").rglob("*.rs")):
        file = path.relative_to(root).as_posix()
        if (any(file.startswith(h) for h in homes) and file not in measured
                and not is_test_only(file, root) and file not in OUTSIDE_SETS):
            found.append(file)
    return found


def load_floors(path):
    """The ratchet's record's `mutation_floors` member (#602); absent reads as none."""
    floors = json.loads(Path(path).read_text()).get("mutation_floors", {})
    if not isinstance(floors, dict):
        raise ValueError("mutation_floors must be an object")
    for file in floors:
        if is_gate_path(file):
            raise ValueError(f"a gate path carries no floor of its own: {file}")
    return floors


def floors_at_commit(path, judged=True):
    """The floors the score step reads at the measured commit: `(floors, note)`.

    `floors` is None where none is read, and `note` then says why: a probe of a diff
    judges no floor (`note` None too: the report's header says so itself), or the commit
    holds no record of them. The record moved from `docs/ratchets.json` to
    `docs/ratchets/tree.json` (now the floors and the duplicate windows' ceiling), so a
    commit older than that move reads the older file, whose `mutation_floors` member is
    the same; `note` names it.
    A commit holding neither reads no floor: a probe prints its scores and is not red for
    that reason, and every other run is red (`report`)."""
    if not judged:
        return None, None
    path = Path(path)
    if path.exists():
        return load_floors(path), None
    older = path.parent.with_suffix(".json")
    if path.name == FLOORS_RECORD.name and path.parent.name == FLOORS_RECORD.parent.name:
        if older.exists():
            return load_floors(older), (f"read from `{older.as_posix()}`, the record this "
                                        f"commit holds (older than `{path.as_posix()}`)")
        return None, (f"neither `{path.as_posix()}` nor `{older.as_posix()}` is at this "
                      f"commit")
    return None, f"`{path.as_posix()}` is not at this commit"


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


# #685 (the keeper's row, 2026-11-03): a measured file's test surface is every
# integration target that names its module, the direct reading `affected_tests.py`
# makes for a pull request that changes the file (#680) before its callers' step:
# the binaries whose sources name the module (a `bsv_rs::<m>` path, a crate-root
# re-export) or whose row (`tests/rows/<stem>.md`) names it or a file of it
# (`Tree.direct`), with `--lib`. The callers' level (one level of the modules
# naming `crate::<module>`, `Tree.users`) is the plan's and a pull request's, where
# a build and not a run per mutant is the cost; in the run it put 216 of the 283
# binaries in a script file's set, 5,237 to 8,090 estimated shard-minutes against
# 903 (the keeper's word of 11-03 16:1xZ; docs/NIGHTLY.md). Until #685 each surface ran
# a fixed list (the script surface `tests/script_*.rs` and five named targets), so
# the #660 tests never met `src/script/spend/key_point.rs`'s mutants nor #625's
# `src/script/templates/multisig.rs`'s, and the measured score left their kills out.
# Two of the pull request's readings are left out: a binary that reads a source's
# text (an `arch_*` walk of `src/`, a literal naming the file), since a mutant
# rewrites the text it reads and its verdict on the text tests no behaviour; and the
# binaries run apart (`APART`: the memory profile, the tracing sink, which the wire
# surface runs beside its selection since #603, `SURFACE_TESTS`); and the cost
# checks (`COST_CHECKS`). Every source of
# a module reaches the same binaries, so the sets differ by module alone. cargo-mutants
# runs one test command per shard, so a shard runs the union of its files' sets.
# The stress suites and wall-clock or time-ratio bounds the mutation loop has always
# left to the full-suite gate (docs/NIGHTLY.md): a bound on time is no verdict on a
# mutant, and on a loaded runner it can fail the baseline. `wallet_http_json_linear_432`
# (#432's time ratios) joins the five the BEEF and Merkle surfaces left out since #685
# brought it into the wallet surfaces' reach. `overlay_ship_discovery_804` (#705's
# probe, run 46372808784) is a stress suite of the memory kind: its honest run holds
# three tests of 16 MiB BEEFs at once, about 3.2 GB resident, past the job's
# `ulimit -v 4000000` (the next binary of the script set, 0.8 GB), so the whole-set
# baseline aborted on a refused allocation before any mutant ran.
COST_CHECKS = {"merkle_path_cost", "beef_deep_chain", "beef_stream_deep", "beef_stream_pause",
               "beef_stream_linear_spend", "wallet_http_json_linear_432",
               "overlay_ship_discovery_804"}


# #603: a surface's feature word and the binaries it runs whatever its selection. The wire
# surface builds `tracing` (outside `full`, #212): `src/wallet/wire/diagnostics.rs` is
# `mod diagnostics;` under `#[cfg(feature = "tracing")]`, so under `full,http` each of its
# mutants rewrote unbuilt text and read `missed` (the complete run of 2026-11-04: 0 of 2),
# and the four `tracing`-gated arms of `processor.rs`'s `invoke_wallet` met no test. Its
# kills are `tests/wire_tracing_sink.rs`, run apart by the Test Suite (`APART`), which the
# selection keeps out: `selection` keys by module and the wire and substrates surfaces are
# both `wallet`'s, so the sink rides on the surface here, never in a file's set.
# #601: the script surface builds `a8-read-in-place` (outside `full`): `src/script/cursor.rs`
# is `mod cursor;` under `#[cfg(feature = "a8-read-in-place")]`, so under `full,http` its
# mutants rewrote unbuilt text and read `missed` (the probe of its pull request: 0 caught of
# 106). Its kills are the library's own tests (`cursor_tests.rs`), which `--lib` runs.
# #601 step 3: and `internal-test-doors`, since the differential and the peak pins are
# `#![cfg(all(feature = "a8-read-in-place", feature = "internal-test-doors"))]`: without the
# doors feature they compile to nothing and every mutant they catch reads as missed. The
# two binaries are run apart in CI (`APART`), so the script surface runs them beside its
# selection, as the wire surface runs the tracing sink.
# #514: the number surface builds `internal-test-doors` (the engine's differential doors).
SURFACE_FEATURES = {"wire": "full,http,tracing",
                    "script": "full,http,a8-read-in-place,internal-test-doors",
                    "numbers": "full,http,internal-test-doors"}
SURFACE_TESTS = {"wire": ["wire_tracing_sink"],
                 "script": ["script_read_in_place_differential_601",
                            "script_read_in_place_peak_601"]}


def surface_features(surface):
    """The surface's `--features` word: `full,http` unless it names its own (#603)."""
    if surface == PROBE_REST:
        return PROBE_REST_FEATURES
    return SURFACE_FEATURES.get(surface, "full,http")


def selection(files, root=Path("."), tree=None):
    """Each measured file to its integration targets: those naming its module (#685, the
    direct reading), or, for a top module the crate does not make public, those of the
    modules calling it (#1752, the callers' level)."""
    import affected_tests  # here, not at the top: it imports this module
    tree = tree or affected_tests.Tree(root)
    by_module = {}
    chosen = {}
    for file in files:
        if surface_of(file) in LIB_ONLY_SURFACES:
            # #514: judged by the library's unit tests alone (`--lib`, every command's)
            chosen[file] = []
            continue
        module = module_of(file)
        if module not in by_module:
            # A top module the crate does not make public no test can name, so its direct
            # set is its row's alone: its set is the binaries of the modules calling it,
            # the callers' level (`Tree.users`), whose doors are the only way a test reaches it.
            reached = (tree.users(module)[1] if module in crate_private(tree)
                       else tree.direct(module))
            by_module[module] = sorted(reached - affected_tests.APART - COST_CHECKS)
    return {file: chosen[file] if file in chosen else by_module[module_of(file)]
            for file in sorted(files)}


PRIVATE_MOD = re.compile(r"^[ \t]*(?:pub[ \t]*\([^)]*\)[ \t]*)?mod[ \t]+([a-z0-9_]+)[ \t]*;",
                         re.MULTILINE)


def crate_private(tree):
    """The top modules `src/lib.rs` declares without `pub` (`mod m;`, `pub(crate) mod m;`), by
    the tree's reading of it: no test can name one, a `bsv_rs::<m>` path or a re-export of it."""
    return set(PRIVATE_MOD.findall(tree.library.get("src/lib.rs", "")))


def module_of(file):
    """A source's top module: `src/<m>/...` is `m`, a crate-root `src/<m>.rs` is `m` (#1187:
    a probe reaches `src/error.rs`, the module `error`)."""
    return file.split("/")[1].removesuffix(".rs")


def shard_tests(chosen, files):
    """The union of `files`' sets in `chosen`: the one test command their shard runs."""
    return sorted({test for file in files for test in chosen.get(file, ())})


# #705: a survivor is confirmed in two stages. Stage one runs `--lib` and a measured
# file's reaching rows, the binaries of its direct set (`selection`, with the surface's
# own `SURFACE_TESTS`) that name the FILE rather than its module: a row (`tests/rows/<stem>.md`)
# naming its path or its file name, or a source naming one of the file's own items (a
# top-level `pub` item, or the file's module name) inside a `bsv_rs::` path or a
# `bsv_rs::{...}` group. Stage two runs only on the mutants stage one did not catch, with
# the shard's whole set, the one-pass command's: so a survivor is a survivor of the whole
# direct set, as before, and a kill in stage one is a kill by a binary of that set. The
# saving is on the kills: a mutant whose own file's tests fail no longer waits behind
# every other binary of its module that cargo runs ahead of them.
CONFIRMATION_STAGES = 2
# The probe's plan mode (#705): one measured file, in shards by its mutants (#1183),
# judged, never recorded.
PROBE_MODE = "probe"
# A probe of a diff (#705, `probe_base`): the plan writes the diff of `src/` from the merge
# base of the base and the pinned commit to the commit beside `plan.json`, and each shard
# lists its candidates through cargo-mutants' own `--in-diff` of it (27.1.0 filters before
# it shards, `main.rs:596-611`), so only a mutant on a line the commit adds or changes (or
# beside a line it removes, `in_diff.rs`'s `affected_lines`) runs. Its floors are not judged
# (the floors judge complete runs alone): a mutant its confirmations left alive is listed
# and the probe is red on it (`report`).
PROBE_DIFF = "probe.diff"
STAGE_METHOD = ("stage one: --lib and the file's reaching rows (a probed file past 21 of "
                "them: the 21 at most that name it, or where none does those writing its "
                "names most often, #1639, #1780), in place, one pass per set of files "
                "sharing them; stage two: the shard's whole set on stage one's survivors; a "
                "timeout of either is re-run once alone (#705, #781)")
OWN_ITEM = re.compile(r"^pub(?:\([^)]*\))?\s+(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?"
                      r"(?:fn|struct|enum|trait|type|const|static|mod|union)\s+([A-Za-z_]\w*)",
                      re.MULTILINE)
CRATE_PATH = r"\b{crate}::((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*)"


# The type a top-level `impl` block is for, its last path segment: `impl X`, `impl T for X`,
# `impl<..> fmt::Display for a::X<..>`.
IMPL_TYPE = re.compile(r"^impl\b(?:<[^{;]*?>)?\s+(?:[^{;]*?\s+for\s+)?&?(?:\w+::)*(\w+)",
                       re.MULTILINE)


def own_items(path, root=Path("."), impls=False):
    """The names a test can reach a file by: its top-level `pub` items and its module's name;
    with `impls` (#1780), also the types its top-level `impl` blocks are for, wherever the
    type is declared, a test reaching those impls by naming the type."""
    file = Path(path)
    text = (root / file).read_text(errors="replace")
    names = set(OWN_ITEM.findall(text))
    names.add(file.parent.name if file.name == "mod.rs" else file.stem)
    if impls:
        names |= set(IMPL_TYPE.findall(text))
    return names


CRATE_GROUP = r"\b{crate}::(?:[A-Za-z_]\w*::)*\{{"


def crate_names(text):
    """Every name a source writes inside a `bsv_rs::` path or a `bsv_rs::...::{...}` group
    at any depth (`bsv_rs as x` read the same), comments of a group dropped."""
    found = set()
    for crate in {"bsv_rs", *re.findall(r"\bbsv_rs\s+as\s+([a-z_]\w*)", text)}:
        for match in re.finditer(CRATE_PATH.format(crate=re.escape(crate)), text):
            found |= set(match.group(1).split("::"))
        for match in re.finditer(CRATE_GROUP.format(crate=re.escape(crate)), text):
            depth, end = 1, match.end()
            while end < len(text) and depth:
                depth += {"{": 1, "}": -1}.get(text[end], 0)
                end += 1
            body = re.sub(r"//[^\n]*", "", text[match.end():end - 1])
            found |= set(re.findall(r"[A-Za-z_]\w*", body))
    return found


def row_names_file(row, path):
    """True when a binary's row (`tests/rows/<stem>.md`) names `path`: the whole path, or its file name
    (`mod.rs` and the other generic names never by the name alone)."""
    import affected_tests
    name = Path(path).name
    if path in row:
        return True
    return name not in affected_tests.GENERIC_NAMES and re.search(
        rf"(?<![\w.-]){re.escape(name)}(?![\w-])", row) is not None


def stage_one(chosen, root=Path("."), tree=None, surfaces=None, impls=False):
    """Each measured file of `chosen` (`selection`'s map) to its stage-one binaries: the
    members of its direct set and of its surface's `SURFACE_TESTS` that name the file. With
    `impls` (a probe's plan, #1780), a file that none of them names this way (a file of
    `impl` blocks for a type declared elsewhere) keeps those that name a type it implements
    (`own_items` with `impls`)."""
    import affected_tests
    tree = tree or affected_tests.Tree(root)
    surfaces = surfaces or measured_files(root)
    names = {}
    result = {}
    for file, direct in sorted(chosen.items()):
        items = own_items(file, root)
        kept, present = [], []
        for binary in sorted({*direct, *SURFACE_TESTS.get(surfaces.get(file), ())}):
            if binary not in tree.texts:
                continue
            present.append(binary)
            if binary not in names:
                names[binary] = crate_names(tree.texts[binary])
            if row_names_file(tree.rows.get(binary, ""), file) or items & names[binary]:
                kept.append(binary)
        if impls and not kept:
            types = own_items(file, root, impls=True)
            kept = [binary for binary in present if types & names[binary]]
        result[file] = kept
    return result


# A probe's stage one of a file that nearly every test reaches is capped: past
# PROBE_STAGE_ONE_ROWS_MOST reaching rows, stage one runs `--lib` and the rows that name the
# file (`row_names_file`, its path or its file name), and of those at most
# PROBE_STAGE_ONE_ROWS_MOST: the earliest by their binaries' names in byte order. Where no
# row names the file (#1780), it runs `--lib` and the PROBE_STAGE_ONE_ROWS_MOST reaching rows
# whose sources write the file's names (`own_items`, its `impl` types among them) most
# often, a tie broken by the binary's name in byte order (`most_naming`). Either way the set
# is a function of the tree alone, the same on every run of one tree, and never more than
# PROBE_STAGE_ONE_ROWS_MOST rows. Stage two is unchanged, the shard's whole set on every
# survivor of stage one, so a mutant is MISSED only when it survives every row that reaches
# its file, and a row left out of stage one can only move a catch from stage one to stage
# two. Why the cap: run 49318443917 (#1639, the diff of `src/primitives/encoding.rs`, 16
# mutants) ran `--lib` and 303 rows a mutant in stage one; the baseline alone took 9 to 12
# minutes of the 50-minute stop, every mutant rebuilt the 303, and the stop judged none of
# the 16, while `--lib` alone catches each of three of them in about 22 seconds. Why the
# rows writing the file's names most often: run 50593690890 (#1780) cut the 49 rows reaching
# `src/transaction/beef_stream/verdict.rs` to none, as no row names it, and left the mutant
# of `Verdict::is_decline` that `beef_stream_memory_bound_91` kills (the second of the 49
# by this count) not confirmed when the shard's stop reached its stage two. The bound is the
# regime of the recorded stage-one costs (PROBE_RECORDED_SECONDS): every `rest` mutant the
# three probes of 2026-12-09 timed sits in a file whose stage one holds at most 21 rows
# (`src/primitives/bignum.rs`, by the tree of bd3a3d4a), and no capped stage one holds more,
# so each is charged by figures measured on stage ones no smaller than it. No figure a row
# is recorded, which is why the set is bounded and the charge does not grow with it.
# The nightly's complete and incremental runs are not capped: their sets are their records'.
PROBE_STAGE_ONE_ROWS_MOST = 21


def most_naming(file, rows, tree, root=Path(".")):
    """The PROBE_STAGE_ONE_ROWS_MOST of `rows` whose sources write `file`'s names (its
    `own_items`, the types of its `impl` blocks among them) most often, each name counted as
    a whole word, a tie by the binary's name in byte order; listed by name (#1780)."""
    words = [re.compile(rf"\b{re.escape(name)}\b")
             for name in sorted(own_items(file, root, impls=True))]
    count = {b: sum(len(w.findall(tree.texts.get(b, ""))) for w in words) for b in rows}
    return sorted(sorted(rows, key=lambda b: (-count[b], b))[:PROBE_STAGE_ONE_ROWS_MOST])


def capped_stage_one(stage_sets, tree, probed, root=Path(".")):
    """A probe's stage one (#1639): each file's set as `stage_one` gives it, except a file of
    `probed` (the files the probe measures) whose set holds more than PROBE_STAGE_ONE_ROWS_MOST
    rows, which keeps the rows that name the file, the first PROBE_STAGE_ONE_ROWS_MOST of
    them by name where they number more, or, where none names it, the rows writing its names
    most often (`most_naming`, #1780); and each such file to the rows it reached before and
    keeps."""
    kept, capped = {}, {}
    for file, rows in stage_sets.items():
        if file not in probed or len(rows) <= PROBE_STAGE_ONE_ROWS_MOST:
            kept[file] = rows
            continue
        own = [b for b in rows if row_names_file(tree.rows.get(b, ""), file)]
        if len(own) > PROBE_STAGE_ONE_ROWS_MOST:
            own = sorted(own)[:PROBE_STAGE_ONE_ROWS_MOST]
        elif not own:
            own = most_naming(file, rows, tree, root)
        kept[file] = own
        capped[file] = {"reaching": len(rows), "stage_one": len(own)}
    return kept, capped


def mutation_args(surface, shard, files=(), tests=None):
    """The shard's cargo-mutants command; `tests` the plan's union for it, else the union
    of the selections of the surface's measured files that `files` (paths or globs) name."""
    patterns = SURFACES.get(surface, [])
    if tests is None:
        named = {str(p) for pattern in files for p in Path().glob(pattern)}
        measured = [f for f, s in measured_files().items()
                    if s == surface and (not files or f in named)]
        tests = shard_tests(selection(measured), measured)
    tests = sorted({*tests, *SURFACE_TESTS.get(surface, ())})
    args = ["cargo", "mutants", "--no-shuffle", "--sharding", "round-robin", "--shard", shard,
            "--features", surface_features(surface)]
    for pattern in files or patterns:
        args += ["--file", pattern]
    if not files:
        for pattern in SURFACE_EXCLUDES.get(surface, ()):
            args += ["--exclude", pattern]
    # These apply to both `cargo test --no-run` and `cargo test`. Arguments
    # after `--` apply only to the latter and would build unrelated targets.
    args += ["--cargo-arg=--locked", "--cargo-arg=--lib"]
    args += [f"--cargo-arg=--test={test}" for test in tests]
    args += ["--cargo-test-arg=--"]
    args += [f"--cargo-test-arg=--skip={prefix}" for prefix in test_skips(surface)]
    return args


# A branch name as a probe's head may name (#705): the characters of a branch, never an
# option, a range or a revision expression.
BRANCH_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._/-]*")


def probe_head(repo, head):
    """A probe's head (#705): a branch of this repository (`refs/remotes/origin/<name>` in
    the pin job's checkout, which fetches every branch) or a full sha on one, as its commit;
    anything else, a pull request's head from another repository among them, refused."""
    refused = (f"the probe's head {head!r} is no branch of this repository and no commit on "
               f"one (a head from another repository is refused) (#705)")
    if FULL_SHA.fullmatch(head):
        on = subprocess.run(["git", "for-each-ref", "--contains", head, "--format=%(refname)",
                             "refs/remotes/origin/"], cwd=repo, capture_output=True, text=True,
                            check=False)
        if on.returncode != 0 or not on.stdout.strip():
            raise SystemExit(refused)
        return head
    if not BRANCH_NAME.fullmatch(head) or ".." in head or head.endswith((".", "/", ".lock")):
        raise SystemExit(refused)
    resolved = subprocess.run(["git", "rev-parse", "--verify", "--quiet", "--end-of-options",
                               f"refs/remotes/origin/{head}^{{commit}}"], cwd=repo,
                              capture_output=True, text=True, check=False)
    if resolved.returncode != 0:
        raise SystemExit(refused)
    return resolved.stdout.strip()


def pin(args):
    """The run's source commit: the dispatch's, never a line's tip at dequeue (#629); a
    probe's head (#705) in its place, the dispatch's commit still checked on its line."""
    commit = args.commit.strip()
    if not FULL_SHA.fullmatch(commit):
        print(f"::error::the pin {args.commit!r} is not a full commit sha (#629)")
        return 1
    # The line is only asked whether it holds the commit; the pin is never read from it.
    held = subprocess.run(["git", "merge-base", "--is-ancestor", commit,
                           f"refs/remotes/origin/{args.line}"], cwd=args.repo, check=False)
    if held.returncode != 0:
        print(f"::error::the dispatch names {commit}, which is not on {args.line}: refused (#629)")
        return 1
    head = (getattr(args, "head", None) or "").strip()
    if head:
        # #705: the workflow and its scripts are the dispatch's commit; the head is only the
        # tree measured, against the probe's base.
        if (getattr(args, "requested", None) or "").strip():
            print("::error::a probe's head is its own commit: dispatch probe_head or commit, "
                  "not both (#705)")
            return 1
        if not (getattr(args, "probe_base", None) or "").strip():
            print("::error::a probe's head is measured against its base: dispatch probe_head "
                  "with probe_base (#705)")
            return 1
        try:
            commit = probe_head(args.repo, head)
        except SystemExit as refusal:
            print(f"::error::{refusal}")
            return 1
    print(f"commit={commit}")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            output.write(f"commit={commit}\n")
    return 0


def checkout_commit(pinned):
    """The pinned commit, refused unless the checkout is at it; a local replay's HEAD."""
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if pinned is not None and head != pinned:
        raise SystemExit(f"the checkout is at {head}, not the pinned {pinned} (#629)")
    return head if pinned is None else pinned


# A mutant's test timeout (#685): its shard's baseline test time times the multiplier,
# never under the surface's floor (until #685 the floor was the fixed timeout). A
# shard runs its files' whole set, 104 to 136 targets at 2d3f5fd1 under the direct
# reading (166 to 216 with the callers' level) where the script surface ran 45: a fixed
# 120 seconds read a survivor whose run outlasts it as a timeout (`multisig.rs:108:19`,
# 168 s on one host at 136), and a mutant only a late binary catches as one too.
MINIMUM_TEST_TIMEOUT = {"script": 120, "beef": 300, "merkle": 120, "wire": 120, "substrates": 120,
                         "identity": 120, "numbers": 120}
TEST_TIMEOUT_MULTIPLIER = 3

# #781 (the keeper's word of 2026-11-04 15:2xZ): a mutant that times out in the shard's
# pass is re-run once, alone, its timeout derived again from a baseline timed on the
# shard as it is then ("the base re-timed"); one that times out again is a timeout row,
# outside the score's denominator, never a survivor and never a kill, as cargo-mutants'
# own classes keep `Timeout` apart from `MissedMutant` and `CaughtMutant`. `run.json`
# carries the mark; a shard without it (the evidence before #781) is judged as it was,
# the timeout counted as not caught.
TIMEOUT_RERUN = 1
TIMEOUT_METHOD = ("re-run once alone (its exact name by --re, its line by --in-diff), "
                  "the baseline re-timed, the shard's timeouts, --jobs 1 (#781)")
# A probe's shard re-runs a mutant that timed out in stage one in its own stage-one set, the
# stage's command for that mutant alone, its baseline re-timed: the set it timed out under,
# so its re-run's cost is that set's, not the whole set's. Its outcome is the mutant's (a
# kill a kill, a second timeout a timeout row) but for a miss: a mutant its own set did not
# catch is a survivor of stage one, confirmed by stage two as any other.
STAGE_ONE_RERUN_METHOD = ("re-run once alone in its own stage-one set (the stage's command "
                          "for the one mutant, its line by --in-diff), the baseline re-timed; "
                          "a miss goes to stage two")
# cargo-mutants 27.1.0 lists every `StructField` mutant of the files whatever `--re`
# and `--exclude-re` say (`arithmetic_room.rs:179:13` on the script surface, nine in
# all at 8264a95d); `--in-diff` of the mutant's line leaves them out, and the name
# leaves out the line's other mutants. The judge still requires the one mutant alone.
REGEX_META = set("\\.+*?()|[]{}^$#&-~")
# libtest's warning for a test past 60 seconds; cargo's line for each test binary it
# runs (verbose, as cargo-mutants runs it: "Running `<target>/debug/deps/<bin> ...`" before
# cargo 1.100, "Running `<target>/debug/build/<package>/<hash>/out/<bin> ...`" since; a
# build script run from that folder is no test binary);
# cargo-mutants' own line for the timeout it derived from the baseline (`debug.log`).
HANGING_TEST = re.compile(r"^test (\S+) has been running for over \d+ seconds", re.MULTILINE)
RUNNING_BINARY = re.compile(
    r"^\s*Running `[^`\s]*/(?:deps|out)/(?!build[-_]script[-_]build)([^`\s/]+)", re.MULTILINE)
AUTO_TIMEOUT = re.compile(r"Auto-set test timeout to (\d+(?:\.\d+)?)s")


class TimeBound(Exception):
    """The shard's deadline reached (#705's six-hour finding): `where` the pass it stopped."""

    def __init__(self, where):
        super().__init__(where)
        self.where = where


# The run's deadline, a `time.monotonic()` reading, set by `run` for its shard alone.
DEADLINE = None
# The surface of a probe's shard, set by `run` for its shard alone (#1183): a timeout's lone
# re-run is started only when it fits inside the deadline (`rerun_fits`). None otherwise.
PROBE_SURFACE = None
# The names the shard has a stage-one verdict for, so a shard its deadline stops in stage
# one writes the ones it did not judge (#1183).
JUDGED: set[str] = set()


# How long a pass the deadline reaches is given to end on its interrupt before its
# session is killed (#705's review): cargo-mutants on SIGINT puts back the source a pass
# mutates in place and ends its tests' process groups.
STOP_GRACE_SECONDS = 120


# A probe's shard (#1183) runs in two parts. Stage one comes first and whole: every mutant of
# the shard is judged by its reaching rows and the record is written before any confirmation
# starts, so a shard that stops later loses no stage-one verdict. A confirmation (stage two
# on a survivor, a timeout's lone re-run) then runs in the time left before the shard's own
# stop, each started only where its worst recorded cost fits (`stage_two_fits`,
# `rerun_fits`); one that does not fit is named and not run: a survivor stage two did not
# confirm is SURVIVED STAGE ONE, NOT CONFIRMED, a timeout not re-run TIMEOUT, NOT RE-RUN,
# and only a survivor stage two also left alive is MISSED. The plan cuts each surface's
# shards so stage one ends within half its job's limit by the worst recorded stage-one costs
# (`probe_stage_one_seconds`), the other half left to the confirmations.
#
# Why: three probes of a diff (runs 48262521729, 48262526165 and 48262530615, of
# 2026-12-09) spent their hours in confirmations. Their score jobs printed stage one caught
# 103, 270 and 228, stage two 0, 0 and 3, the lone re-runs 0, 0 and 0: stage one had run in
# every shard, while stage two (on `rest` a 10-minute whole-set baseline, then up to 9.4
# minutes a survivor) and the lone re-runs (26 to 38 minutes each) held the shards to their
# job's limit. Sized by stage one, a shard's stage one ends within half its job.
#
# A probe's shard stops itself before its job's limit, so its record is always written and
# uploaded: its stop is the job's limit less the setup before the run step (at most 3.5
# minutes recorded while each shard built cargo-mutants, about 2 since the tool is built once
# a run), the grace a stopped pass is given, and the package and upload after it. The job's
# limit and the stop are derived here alone: the workflow's probe `timeout-minutes` is
# PROBE_JOB_TIMEOUT_MINUTES (the scripts' tests pin the literal to it), and `run` takes the
# smaller of PROBE_SHARD_DEADLINE_MINUTES and the deadline the step passes.
# 5 + 50 + 2 + 3 is the job's 60 exactly: the margin is what the recorded setup (at most 3.5
# minutes, about 2 since the tool is carried) leaves under 5.
PROBE_JOB_TIMEOUT_MINUTES = 60
PROBE_SETUP_MINUTES = 5
PROBE_AFTER_MINUTES = 3
PROBE_SHARD_DEADLINE_MINUTES = (PROBE_JOB_TIMEOUT_MINUTES - PROBE_SETUP_MINUTES
                                - STOP_GRACE_SECONDS // 60 - PROBE_AFTER_MINUTES)
# The share of a probe's job by whose end stage one finishes, from the job's start, by the
# worst recorded stage-one costs (`probe_stage_one_seconds`): half.
PROBE_STAGE_ONE_SHARE = (1, 2)
# The worst recorded seconds of each cost a probe's shard meets, by surface (the three probes
# of 2026-12-09, `docs/NIGHTLY.md`): `stage_one` the mean of a shard's stage-one mutants that
# did not time out (their builds and their tests), worst over the recorded shards; `baseline`
# the mean of a shard's stage-one pass baselines, worst over the recorded shards; `timeout` a
# stage-one timeout; `pass` the dearest single stage-one mutant that did not time out;
# `whole_baseline` the whole set's baseline (stage two's, or a lone re-run's); `survivor` a
# survivor's stage two. Each figure is the measured seconds rounded up to a whole second,
# never under what was measured. A surface with no record of a cost takes the dearest
# recorded at its own opt-level (`probe_seconds`).
PROBE_RECORDED_SECONDS = {
    "beef": {"stage_one": 30, "baseline": 137, "pass": 46, "timeout": 314,
             "whole_baseline": 608},
    # #1183: measured at opt-level 1 on hosted runners in run 49717096033 (11 shards, each
    # ended, all 105 mutants judged), the level the surface's shards run their tests at; the
    # timeout is run 50457975173's `numbers` 1/5 (188 seconds, 68 to build and 120 to its
    # limit), past the 131 that run recorded.
    "numbers": {"stage_one": 61, "baseline": 201, "pass": 91, "timeout": 188,
                "whole_baseline": 24, "survivor": 24},
    # #514: `stage_one`, `baseline` and `pass` are the probes of #1763's head (runs
    # 50440739541 and 50457975173, 14 `rest` shards at opt-level 0, read from each pass's
    # `outcomes.json`): the dearest shard's mean mutant 300 seconds and its dearest mutant
    # 303 (50457975173's `rest` 4/7), the dearest shard's mean baseline 355
    # (50457975173's `rest` 1/7: 333, 324 and 408). Every pass of theirs runs the whole
    # `--lib` at opt-level 0 (151 to 398 seconds of tests a baseline), the number engine's
    # seeded sweeps among it, and a caught mutant takes about as long: the 73, 171 and 150
    # the probes of 2026-12-09 measured held the plan to 7 shards of 8 mutants, and two of
    # them reached their deadline. The others are the probes of 2026-12-09; no `rest`
    # mutant of these two runs timed out or reached stage two.
    PROBE_REST: {"stage_one": 300, "baseline": 355, "pass": 303, "timeout": 314,
                 "whole_baseline": 623, "survivor": 565},
}
# #514: what a surface with no record of a cost is charged beside the dearest record at its
# own opt-level (`probe_seconds`), and the least a capped stage one is charged: the `rest`
# shards of the probes of 2026-12-09, `--lib` at opt-level 0 before the number engine's
# seeded sweeps joined it. `rest`'s own row no longer stands for them: its `--lib` is the
# whole crate's, while every surface's shard skips the unit tests of the modules outside its
# root (`test_skips`), the number engine's among them, so the refreshed row would charge a
# surface a cost its shards do not run.
PROBE_UNRECORDED_SECONDS = {"stage_one": 73, "baseline": 171, "pass": 150, "timeout": 314,
                            "whole_baseline": 623, "survivor": 565}
# The worst recorded share of a shard's mutants that timed out in stage one (2 of 18, a
# `rest` shard; 2 of 21 on BEEF): a diff's hangs are its tests', not its surface's, so every
# surface takes it.
PROBE_TIMEOUT_SHARE = (2, 18)
# The shard's own listings and plan read before any pass.
PROBE_LISTING_SECONDS = 60
# A probe's whole cost said by its plan and bounded: by default at most PROBE_RUNNER_MINUTES
# of its shards' budgeted minutes (`probe_budget_minutes`). A probe past it is cut: it keeps
# every shard of the six funded groups (PROBE_MONEY_SURFACES) and a share of each other
# surface's round-robin shards (each a uniform sample of the surface's mutants) and names
# every mutant it left out, in its plan and its score. The dispatch's
# `probe_runner_hours` raises the bound for one run, to at most PROBE_RUNNER_HOURS_MOST
# (`probe_runner_bound`). Of the three recorded diffs (their plans take 7, 27 and 44 shards)
# the default cuts the second and the third.
PROBE_RUNNER_MINUTES = 12 * 60
PROBE_RUNNER_HOURS_MOST = 96
# What the bound charges a shard: the minutes shards of its surface measured, not its job's
# limit. Until this the bound charged every shard its job's 60 minutes, so twelve shards were
# the most a probe ran by default. Run 48392796420 (2026-12-09, a diff of 265 mutants on the
# number and script surfaces, 17 shards planned) kept 12 and left 73 mutants out; its twelve
# jobs then took 5 to 26 minutes, 190 in all against the 720 charged, and the probe was red
# on the mutants it never ran.
#
# A measure is a probe run's shard minutes as `timing` reads them from its artifacts and its
# jobs, one file a run under PROBE_MEASURES_DIR. It is kept beside this script, not under
# `docs/`: a probed head runs the dispatched commit's `.github/scripts` (the workflow puts
# them in the head's place), so a probe of any head reads the dispatched commit's measures,
# never the head's own. A surface's measure (`probe_measures`) is the mean over its measured
# shards: the fixed minutes a shard (its job less its mutants' stage one and stage two: the
# setup, the baselines, the lone re-runs, the upload) and the minutes a mutant. The bound is
# on a sum of shards, so the sum is estimated by the measured means and not by the dearest
# shard; PROBE_BUDGET_MARGIN, half again, is what a slower runner and a diff with more to
# confirm take, the share a complete run's shard is planned under too (SHARD_BOUND_MINUTES,
# two thirds of its limit). No shard is charged more than its job's limit, which is the
# most it can cost, and a surface with no measure is charged that limit, as every surface
# was: the plan promises nothing no run measured. The budget decides only which shards a
# probe runs. How many mutants a shard holds is unchanged (`probe_count`, the worst recorded
# stage-one costs inside half the job), and so are the job's limit and the shard's own stop:
# a budget that proves too low costs runner minutes, never a verdict.
PROBE_MEASURES_DIR = Path(__file__).resolve().parent / "probe_minutes"
# The schema `timing` writes and `probe_measures` reads; a file of any other is no measure.
PROBE_MEASURE_SCHEMA = "shard-minutes/1"
PROBE_BUDGET_MARGIN = (3, 2)
# A probe's shard jobs run at most this many at once, whatever the window or the dispatch's
# `heavy_max_parallel` gives (#1183).
PROBE_MAX_PARALLEL = 12
# The six measured groups a cut never touches: the interpreter, the BEEF and Merkle readers,
# the wallet's wire and substrates, the numbers. A bound that must cut funds every shard of
# theirs before any other group's (`probe_cut`), and a bound that cannot hold them refuses the
# plan with the hours that do: a probe never ends with a mutant of these left out by its
# budget, whether its plan is whole or the part a dispatch names. Runs 48729042673 and
# 48742885680 (2026-12-11, two heads of one change to the readers that decide whether a
# payment's proof is valid) shared the cut among every group and left 16 and 24 of the BEEF
# surface's mutants out. The six are not all the code a payment rests on: the identity
# surface and `rest` (the keys and signatures, the hashes, the sighash, the transaction's own
# reader, writer and fees, the key deriver and the proto wallet, `auth`, `overlay`, `kvstore`
# and `registry` among its files) can be cut, and a cut of them is red and names each mutant.
PROBE_MONEY_SURFACES = ("script", "beef", "merkle", "wire", "substrates", "numbers")
# What a probe's score calls a mutant its bound left out, in its error and on its scoreboard.
LEFT_OUT_WORDS = "NOT JUDGED: left out by the bound"
# What it calls the mutants of a plan that lists some and holds no shard: nothing ran, so
# nothing is judged, and such a score is red whatever emptied its plan.
NO_SHARD_WORDS = "NOT JUDGED: the plan holds no shard"
# What it calls a probe of a file whose plan names a part of the file's shards.
FILE_PART_WORDS = ("a probe of a file in a part of its shards judges no floor: probe_shards is "
                   "a diff's input, and a file runs whole")


# The one configuration the tool is given. The entries live one file a measured source
# (`.cargo/mutants.d/<source-stem>.toml`) and cargo-mutants reads one file, so every
# execution of the tool here passes it the assembled file by its own `--config`
# (`mutants_entries.write_assembled`: the settings of `.cargo/mutants.toml`, then every
# entry; a tree older than the folder is given its `.cargo/mutants.toml` as it stands).
# The option is added where the tool is started and never to a stored command: a
# shard's `command` in `run.json`, a stage's and a re-run's are the forms the judge
# compares, and the scratch path is the runner's, no part of them.
ASSEMBLED: dict[str, Path] = {}


def tool_config():
    """The assembled configuration's path, written once a process and tree."""
    here = str(Path.cwd())
    if here not in ASSEMBLED:
        try:
            ASSEMBLED[here] = mutants_entries.write_assembled()
        except (ValueError, tomllib.TOMLDecodeError) as fault:
            raise SystemExit(f"the mutants' entries cannot be assembled: {fault}")
        print(f"cargo-mutants is given --config {ASSEMBLED[here]}: the settings of "
              f"{mutants_entries.CONFIG} and the entries of {mutants_entries.entries_dir()}",
              flush=True)
    return ASSEMBLED[here]


def with_config(command):
    """A cargo-mutants command as it is started: `--config <the assembled file>` after
    `cargo mutants`. Any other command is returned as given."""
    if list(command[:2]) != ["cargo", "mutants"]:
        return command
    return [*command[:2], "--config", str(tool_config()), *command[2:]]


def stated_apart(candidates, config_text):
    """The listed candidates less the `StructField` mutants an `exclude_re` entry of
    the assembled configuration names, and those mutants' names (#705).

    cargo-mutants 27.1.0 applies `exclude_re` to every genre but `StructField`: a
    field-deletion mutant an entry states equivalent is listed and run all the same (run
    47105249331 at 83b68c4e: `src/identity/client.rs:404:21`, `405:21` and `406:21`, stated
    the day before, counted as the file's three survivors). The run applies the entries to
    that genre itself, by the entry's own text against the mutant's name as the tool prints
    it, so a line shift still makes the entry stop matching and the mutant reappear. No
    other genre is touched: the tool has left those out already. An entry Python's `re`
    cannot read stops the shard, never a silent miss. `run_shard` takes them out under the
    two stages alone: the one pass of `--stages 1` names no mutant, so the tool runs them
    there and they stay candidates, named in `run.json` as `stated_run`."""
    excluded, _ = mutants_exclusions(config_text)
    patterns = []
    for entry in sorted(excluded):
        try:
            patterns.append(re.compile(entry))
        except re.error as fault:
            raise SystemExit(f"an exclude_re entry is no pattern here ({fault}): {entry}")
    stated = sorted(m["name"] for m in candidates if m.get("genre") == "StructField"
                    and any(p.search(m["name"]) for p in patterns))
    if not stated:
        return candidates, []
    return [m for m in candidates if m["name"] not in stated], stated


def stop_pass(process):
    """A pass the deadline reached, stopped: SIGINT to cargo-mutants, up to
    STOP_GRACE_SECONDS for it to end, then SIGKILL to its whole session (it was started in
    a session of its own), so no `cargo test` it started runs on into the package step."""
    process.send_signal(signal.SIGINT)
    try:
        process.wait(timeout=STOP_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    process.wait()


def bounded_run(command, environment, where):
    """One cargo-mutants pass under the shard's deadline, when `run` set one: a pass the
    deadline reaches is stopped (`stop_pass`: the tool interrupted, then its session
    killed) and the shard stops with it, `where` naming the pass."""
    command = with_config(command)
    if DEADLINE is None:
        return subprocess.run(command, check=False, env=environment)
    left = DEADLINE - time.monotonic()
    if left <= 0:
        raise TimeBound(where)
    process = subprocess.Popen(command, env=environment, start_new_session=True)
    try:
        return subprocess.CompletedProcess(command, process.wait(timeout=left))
    except subprocess.TimeoutExpired:
        stop_pass(process)
        raise TimeBound(where) from None


def run(args):
    """A shard's passes; under `--deadline-minutes` a shard its deadline reaches writes the
    partial record the judge reads as incomplete by time (exit INCOMPLETE_BY_TIME)."""
    global DEADLINE, PROBE_SURFACE
    minutes = getattr(args, "deadline_minutes", None)
    plan_path = getattr(args, "plan", None)
    try:
        probe = plan_path is not None and json.loads(
            Path(plan_path).read_text()).get("mode") == PROBE_MODE
    except (OSError, ValueError):
        probe = False  # `run_shard` reads the plan again and says why it cannot
    if probe:
        # #1183: a probe's shard stops itself before its job's limit, the deadline derived
        # from that limit here alone, so its record is always written.
        minutes = (PROBE_SHARD_DEADLINE_MINUTES if minutes is None
                   else min(minutes, PROBE_SHARD_DEADLINE_MINUTES))
        PROBE_SURFACE = args.surface
    DEADLINE = None if minutes is None else time.monotonic() + minutes * 60
    JUDGED.clear()
    metadata = {}
    try:
        status = run_shard(args, metadata)
        # The shard ran to its end: its record says so, so a probe's score tells a shard its
        # job's limit cancelled (no mark) from one that finished (#1183).
        record = args.output.resolve() / "run.json"
        if record.exists():
            write_json(record, {**json.loads(record.read_text()), "finished": True})
        return status
    except TimeBound as bound:
        metadata.update(exit_code=INCOMPLETE_BY_TIME,
                        incomplete={"by": "time", "deadline_minutes": minutes,
                                    "reached_in": bound.where})
        listed = args.output.resolve() / "candidates.json"
        if probe and listed.exists():
            # #1183: what the shard did not judge, by name, so the score names each.
            metadata["not_judged"] = without_entry(
                [m["name"] for m in json.loads(listed.read_text())], JUDGED)
        write_json(args.output.resolve() / "run.json", metadata)
        print(f"::error::{args.surface} {args.shard}: the shard reached its {minutes}-minute "
              f"deadline in {bound.where}; its record is incomplete by time", flush=True)
        return INCOMPLETE_BY_TIME
    finally:
        DEADLINE = PROBE_SURFACE = None


def run_shard(args, metadata):
    plan_path = getattr(args, "plan", None)
    night = None if plan_path is None else json.loads(Path(plan_path).read_text())
    if getattr(args, "surface", None) == PROBE_REST and (
            night is None or night.get("probe_base") is None):
        # #1187: the rest shard is a probe's alone; a night's or a complete run's plan holds
        # no file of it, so neither runs one, and no folder is left behind.
        raise SystemExit("the rest shard runs from a probe's plan alone (#1187)")
    root = args.output.resolve()
    # Never let an interrupted retry inherit an older run's successful evidence.
    root.mkdir(parents=True, exist_ok=False)
    files, allow_empty, tests = list(args.file), False, None
    if night is not None:
        # Cut 7: an incremental plan names the files to mutate; a complete one, the globs.
        if night["mode"] in ("incremental", PROBE_MODE):
            files, allow_empty = night["files"].get(args.surface, []), True
            if not files:
                raise SystemExit(f"the plan measures no file of {args.surface}: no shard of it runs")
        # #685: the plan's per-file sets, the union over the surface's files tonight.
        tests = night["surface_tests"][args.surface]
        stage_sets = night.get("stage_one")
        probe = night.get("probe_base")
    else:
        stage_sets = probe = None
    stages = getattr(args, "stages", CONFIRMATION_STAGES)
    command = mutation_args(args.surface, args.shard, files, tests)
    if probe:
        # #705: the plan's diff, its digest checked; the tool's own diff mode filters the
        # listing, so a shard's candidates are the mutants on the commit's own lines.
        diff = (Path(plan_path).parent / probe["diff"]).resolve()
        if hashlib.sha256(diff.read_bytes()).hexdigest() != probe["diff_sha256"]:
            raise SystemExit("the probe's diff is not the plan's")
        command += ["--in-diff", str(diff)]
    environment = shard_environment(args.surface)
    print(shlex.join(command), flush=True)
    # A separate manifest exists even if the baseline or a worker fails.
    with (root / "candidates.json").open("w") as dest:
        subprocess.run(with_config(command) + ["--list", "--json"], stdout=dest, check=True,
                       env=environment)
    if probe and not (root / "candidates.json").read_text().strip():
        # cargo-mutants 27.1.0 prints nothing when the diff meets no mutant (`NoMutants`,
        # exit 0, before the listing): no candidate.
        (root / "candidates.json").write_text("[]\n")
    candidates = json.loads((root / "candidates.json").read_text())
    assigned = (night or {}).get("probe_shard_of", {}).get(args.surface)
    if assigned is not None and stages != CONFIRMATION_STAGES:
        raise SystemExit("a probe's plan that assigns its shards' mutants runs two stages")
    if assigned is not None or (night is not None and night.get("mode") == PROBE_MODE
                                and candidates and stages == CONFIRMATION_STAGES):
        # #1183: a mutant the tool lists twice (one source under two module paths) is judged
        # once, in the shard that holds its first copy. #514: where the plan assigns each
        # mutant its shard, the shard's are the plan's, one stage-one set's.
        candidates, twin_names, dropped = (
            drop_twins(command, args.shard, candidates, environment) if assigned is None
            else assigned_candidates(command, args.shard, assigned, environment))
        write_json(root / "candidates.json", candidates)
        if dropped:
            metadata["duplicates_dropped"] = dropped
        if twin_names:
            metadata["twins"] = twin_names
    try:
        kept, stated = stated_apart(candidates, mutants_entries.assembled_text())
    except (ValueError, tomllib.TOMLDecodeError) as fault:
        raise SystemExit(f"the mutants' entries cannot be assembled: {fault}")
    if stated and stages == CONFIRMATION_STAGES:
        # #705: the stated `StructField` mutants the tool listed all the same are no
        # candidates, so no stage is given them and the judge counts none of them (a stage
        # whose lines reach one may still run it; its outcome is left out by name).
        candidates = kept
        write_json(root / "candidates.json", candidates)
        metadata["stated"] = stated
    elif stated:
        # The one pass names no mutant, so the tool runs a stated field deletion all the
        # same and writes its outcome beside the others: nothing is taken out, each stays a
        # candidate the judge counts, as before #705, and the record says so.
        metadata["stated_run"] = stated
        print(f"{args.surface} {args.shard}: one pass (--stages 1) takes no stated field "
              f"deletion out; the tool runs and the judge counts {len(stated)}: "
              + "; ".join(stated), flush=True)
    metadata.update({
        "surface": args.surface, "shard": args.shard,
        "commit": checkout_commit(args.commit),
        "command": command,
        "cargo_incremental": "1",
        "timeout_rerun": TIMEOUT_RERUN,
        "rustc_version": subprocess.check_output(["rustc", "--version"], text=True).strip(),
        "build_environment": {key: environment.get(key) for key in (
            "CARGO_BUILD_JOBS", "CARGO_PROFILE_DEV_DEBUG", "CARGO_PROFILE_TEST_DEBUG",
            "CARGO_TARGET_DIR", "CARGO_INCREMENTAL", TEST_OPT_LEVEL_VARIABLE,
        )},
        "test_opt_level": environment.get(TEST_OPT_LEVEL_VARIABLE, TEST_OPT_LEVEL_DEFAULT),
        "files": sorted({str(p) for pattern in files or SURFACES[args.surface]
                         for p in Path().glob(pattern)
                         if files or in_surface(str(p), args.surface)}),
        **({"probe_base": {k: probe[k] for k in ("ref", "base_commit", "merge_base",
                                                  "diff_sha256")}} if probe else {}),
        **({"probe": True} if night is not None and night.get("mode") == PROBE_MODE else {}),
    })
    if not candidates and allow_empty:
        # A night's file may generate no mutant (a module of declarations), and a
        # round-robin shard past the night's last mutant has none: no baseline runs.
        metadata.update(exit_code=0, empty=True)
        write_json(root / "run.json", metadata)
        print(f"{args.surface} {args.shard}: no mutant in this shard of the night's files")
        return 0
    if stages == CONFIRMATION_STAGES:
        if stage_sets is None:
            import affected_tests
            tree = affected_tests.Tree(Path("."))
            stage_sets = stage_one(selection(metadata["files"], tree=tree), tree=tree)
        metadata["confirmation"] = CONFIRMATION_STAGES
        metadata["stage_one"] = {f: stage_sets.get(f, []) for f in sorted(
            {m["file"] for m in candidates})}
    write_json(root / "run.json", metadata)
    limits = timeout_args(args.surface)
    command += [*limits, "--output", str(root)]
    if stages == CONFIRMATION_STAGES:
        return staged_run(root, args.surface, metadata, candidates, environment)
    print(shlex.join(command), flush=True)
    result = bounded_run(command, environment, "the shard's pass")
    metadata["exit_code"] = result.returncode
    write_json(root / "run.json", metadata)
    if result.returncode not in (0, 2, 3):
        return result.returncode
    metadata["reruns"], status = lone_reruns(root, metadata["command"], limits, environment)
    write_json(root / "run.json", metadata)
    return status if status not in (0, 2, 3) else result.returncode


# What a shard prints when the surface's whole listing does not give its candidates
# (`drop_twins`).
LISTING_DISAGREES = ("::warning::the surface's whole listing does not give this shard's "
                     "candidates at its round-robin positions; a mutant the tool lists twice "
                     "is not dropped here")


def drop_twins(command, shard, candidates, environment):
    """A probe's shard's candidates with each mutant the tool lists twice kept once (#1183):
    the surface's whole listing (`--shard 0/1`, nothing built) read for the entries the
    same in every field (`mutant_key`); the shard's own round-robin positions (`k`, `k + n`,
    ...) of it lose the later copies (`kept_entries`), and the names it keeps that the tool
    lists twice are its `twins`, each run by the first of two slices (`HALVES`). Returns the
    candidates, the twins and the names dropped; a listing that is not the shard's is read
    as no duplicate."""
    if "--shard" not in command:
        return candidates, [], []
    entries = whole_listing(command, environment) or []
    index, count = (int(x) for x in shard.split("/"))
    positions = list(range(index, len(entries), count))
    if [entries[i]["name"] for i in positions] != [m["name"] for m in candidates]:
        # Why no duplicate is dropped here: the judge's later `duplicate candidates` or
        # `duplicate mutant` error has its cause in the log.
        print(LISTING_DISAGREES, flush=True)
        return candidates, [], []
    gone, doubled = set(kept_entries(entries)[1]), twins(entries)
    kept = [entries[i] for i in positions if i not in gone]
    return (kept, sorted({m["name"] for m in kept if mutant_key(m) in doubled}),
            [entries[i]["name"] for i in positions if i in gone])


def whole_listing(command, environment):
    """The surface's whole listing for a shard's `command` (`--shard 0/1`, nothing built), or
    None where the tool lists nothing readable."""
    whole = list(command)
    whole[whole.index("--shard") + 1] = "0/1"
    with tempfile.TemporaryFile("w+") as dest:
        listed = subprocess.run(with_config(whole) + ["--list", "--json"], stdout=dest,
                                check=False, env=environment)
        dest.seek(0)
        text = dest.read()
    try:
        return json.loads(text) if listed.returncode == 0 and text.strip() else None
    except ValueError:
        return None


def assigned_candidates(command, shard, assigned, environment):
    """A probe's shard's candidates where its plan assigns each listed mutant its shard
    (#514, `probe_assignment`): the surface's whole listing (`whole_listing`), refused unless
    it names the plan's mutants in the plan's order, then the entries the plan gives this
    shard. A later copy of a mutant the tool lists twice is in no shard; it is named dropped
    by the shard holding its first copy, and that copy is among the shard's `twins`
    (`drop_twins`). Returns the candidates, the twins and the names dropped."""
    entries = whole_listing(command, environment)
    if entries is None or [m["name"] for m in entries] != assigned["names"]:
        raise SystemExit("the surface's listing is not the one the plan assigned its shards "
                         "by (#514): no shard of it can take its mutants")
    index = int(shard.split("/")[0])
    shards, doubled, first = assigned["shards"], twins(entries), {}
    for i, mutant in enumerate(entries):
        first.setdefault(mutant_key(mutant), i)
    kept = [m for m, k in zip(entries, shards) if k == index]
    dropped = [m["name"] for m, k in zip(entries, shards)
               if k is None and shards[first[mutant_key(m)]] == index]
    return kept, sorted({m["name"] for m in kept if mutant_key(m) in doubled}), dropped


def shard_environment(surface, base=None):
    """The environment a shard's cargo runs in: `base` (the job's, `os.environ` when None),
    incremental builds, and the surface's own settings (SURFACE_BUILD_ENVIRONMENT), which
    take the place of the job's."""
    return {**(os.environ if base is None else base), "CARGO_INCREMENTAL": "1",
            **SURFACE_BUILD_ENVIRONMENT.get(surface, {})}


def surface_test_opt_level(surface):
    """The opt-level a surface's shards run their tests at by this table (#1183): the level
    SURFACE_BUILD_ENVIRONMENT gives it, else the test profile's own."""
    return SURFACE_BUILD_ENVIRONMENT.get(surface, {}).get(TEST_OPT_LEVEL_VARIABLE,
                                                          TEST_OPT_LEVEL_DEFAULT)


def test_opt_level(metadata):
    """The opt-level a shard's record says its tests ran at (#1183): its `test_opt_level`,
    else the variable its `build_environment` kept, else the test profile's own (a record
    written before the level was recorded, whose environment did not set it)."""
    if "test_opt_level" in metadata:
        return str(metadata["test_opt_level"])
    kept = (metadata.get("build_environment") or {}).get(TEST_OPT_LEVEL_VARIABLE)
    return TEST_OPT_LEVEL_DEFAULT if kept is None else str(kept)


def timeout_args(surface):
    """The shard's limits, the same for its pass and each lone re-run."""
    minimum = (max(MINIMUM_TEST_TIMEOUT.values()) if surface == PROBE_REST
               else MINIMUM_TEST_TIMEOUT[surface])
    return ["--minimum-test-timeout", str(minimum),
            "--timeout-multiplier", str(TEST_TIMEOUT_MULTIPLIER), "--build-timeout", "300",
            "--jobs", "1"]


def exact_name(name):
    """A regex matching `name` alone, by the escapes of Rust's `regex::escape`."""
    return "^" + "".join("\\" + c if c in REGEX_META else c for c in name) + "$"


# The options `lone_command` drops with their values: the sharding, the output, and the
# shard's limits, which `run` appends to the stored command in place and `lone_reruns`
# appends again, and a diff probe's `--in-diff` (#705), which the re-run names by its line; clap refuses an option given twice (`ArgAction::Set`, clap_builder
# 4.5.27 `parser.rs:1201-1209`, cargo-mutants 27.1.0's lock), which cargo-mutants exits 1.
LONE_DROPPED = ("--sharding", "--shard", "--output", "--minimum-test-timeout",
                "--timeout-multiplier", "--build-timeout", "--jobs", "--in-diff")


def lone_command(command, mutant, diff, halves=False):
    """The shard's command for one mutant: no sharding, its name and its line (#781); a
    mutant the tool lists twice (`twins`) by the first of two slices (`HALVES`)."""
    args, kept = iter(command), []
    for arg in args:
        if arg in LONE_DROPPED:
            next(args, None)
        else:
            kept.append(arg)
    return kept + ["--re", exact_name(mutant["name"]), "--in-diff", str(diff),
                   *(HALVES if halves else ())]


def line_diff(mutant):
    """A diff touching the mutant's line alone, its text unchanged (cargo-mutants checks it)."""
    file, line = mutant["file"], mutant["span"]["start"]["line"]
    text = Path(file).read_text().split("\n")[line - 1]
    return f"--- a/{file}\n+++ b/{file}\n@@ -{line},1 +{line},1 @@\n-{text}\n+{text}\n"


def seconds(entry):
    return round(sum(phase["duration"] for phase in entry.get("phase_results") or ()), 3)


def test_timeout(out):
    """The test timeout cargo-mutants set from its baseline, read from its `debug.log`."""
    path = out / "debug.log"
    found = AUTO_TIMEOUT.findall(path.read_text(errors="replace")) if path.is_file() else []
    return float(found[-1]) if found else None


def log_names(path):
    """The test binary a log ran last (its file name, no host path) and the tests libtest
    saw running past a minute."""
    if not path.is_file():
        return {"binary": None, "tests": []}
    text = path.read_text(errors="replace")
    binaries = RUNNING_BINARY.findall(text)
    return {"binary": binaries[-1] if binaries else None,
            "tests": sorted(set(HANGING_TEST.findall(text)))}


def lone_reruns(root, command, limits, environment):
    """Every mutant the shard's pass timed out, re-run once alone under `rerun/<n>/`."""
    out = root / "mutants.out"
    outcome = pass_record(out / "outcomes.json", "the shard's pass")
    if isinstance(outcome, Unread):
        # No verdict and no empty set of timeouts: the shard fails, in words.
        print(f"::error::{outcome}", flush=True)
        return [], 1
    timed_out = [(entry, out) for entry in outcome["outcomes"]
                 if entry["scenario"] != "Baseline" and entry["summary"] == "Timeout"]
    return reruns_of(root, timed_out, command, limits, environment)


def reruns_of(root, timed_out, command, limits, environment, not_run=None, twin_names=(),
              own_sets=None, surface=None, first=0):
    """Each `(entry, out)` timed out in the pass whose output is `out`, re-run once alone
    under `rerun/<n>/` (`n` from `first`) by the shard's whole command (#781; #705's two
    stages share it). In a probe's shard a mutant that timed out in stage one is re-run in its
    own stage-one set instead (`own_sets`, its name to its file's reaching rows, by
    `stage_command` for that mutant alone, `surface` the shard's), and a re-run that does not
    fit inside the deadline (`rerun_fits`: a re-run in its own set by its own pass's measured
    baseline, `measured_rerun_seconds`; one of the whole set by the recorded worst, since it
    builds a copied tree its pass did not), or one the deadline stops, is not run: the
    mutant's name goes to `not_run`, TIMEOUT, NOT RE-RUN (#1183)."""
    reruns, status = [], 0
    for index, (entry, out) in enumerate(timed_out, start=first):
        mutant = entry["scenario"]["Mutant"]
        own = None if own_sets is None else own_sets.get(mutant["name"])
        if (not_run is not None and PROBE_SURFACE is not None and DEADLINE is not None
                and not rerun_fits(DEADLINE - time.monotonic(), PROBE_SURFACE,
                                   None if own is None
                                   else measured_rerun_seconds(out, entry, PROBE_SURFACE))):
            not_run.append(mutant["name"])
            print(f"{mutant['name']}: its lone re-run does not fit inside the shard's deadline; "
                  f"TIMEOUT, NOT RE-RUN", flush=True)
            continue
        where = root / "rerun" / str(index)
        where.mkdir(parents=True)
        (where / "line.diff").write_text(line_diff(mutant))
        if own is None:
            lone = lone_command(command, mutant, where / "line.diff",
                                mutant["name"] in twin_names) + limits + ["--output", str(where)]
        else:
            lone = stage_command(surface, [mutant], own, where / "line.diff",
                                 halves=mutant["name"] in twin_names) + ["--output", str(where)]
        print(shlex.join(lone), flush=True)
        try:
            result = bounded_run(lone, environment, f"re-run {index}")
        except TimeBound:
            if not_run is None or PROBE_SURFACE is None:
                raise
            # #1183: a probe's re-run the deadline stops leaves its timeout standing.
            not_run.append(mutant["name"])
            continue
        if result.returncode not in (0, 2, 3):
            status = status or result.returncode
        again = None
        outcome = pass_record(where / "mutants.out" / "outcomes.json", f"re-run {index}")
        if isinstance(outcome, Unread):
            # The re-run gives no verdict: its record holds none and the shard fails.
            print(f"::error::{outcome}", flush=True)
            status = status or 1
        else:
            again = [e for e in outcome["outcomes"]
                     if e["scenario"] != "Baseline" and e["scenario"]["Mutant"]["name"] == mutant["name"]]
        second = again[0] if again and len(again) == 1 else None
        kind = OUTCOMES.get(second["summary"]) if second else None
        # A probe's re-run that caught its mutant names the tests that did (`caught_by`).
        catcher = (caught_by(where / "mutants.out", second)
                   if PROBE_SURFACE is not None and kind == "caught" else None)
        reruns.append({
            "index": index, "file": mutant["file"], "mutant": mutant["name"],
            "method": TIMEOUT_METHOD if own is None else STAGE_ONE_RERUN_METHOD,
            **({} if own is None else {"stage": 1, "tests": list(own),
                                       **({"halves": True} if mutant["name"] in twin_names
                                          else {})}),
            "command": lone, "exit_code": result.returncode,
            "pass": {"outcome": "timeout", "seconds": seconds(entry), "log": entry.get("log_path"),
                     "test_timeout": test_timeout(out),
                     "named": log_names(out / entry["log_path"]) if entry.get("log_path") else None},
            "rerun": {"outcome": kind, "seconds": seconds(second) if second else None,
                      "test_timeout": test_timeout(where / "mutants.out"),
                      "log": second.get("log_path") if second else None,
                      "named": (log_names(where / "mutants.out" / second["log_path"])
                                if second and second.get("log_path") else None),
                      **({"caught_by": catcher} if catcher is not None else {})},
        })
    return reruns, status


def lines_diff(mutants):
    """A diff touching each mutant's line alone, its text unchanged: `line_diff` over many,
    one hunk a line, the files and lines in order."""
    by_file = {}
    for mutant in mutants:
        by_file.setdefault(mutant["file"], set()).add(mutant["span"]["start"]["line"])
    parts = []
    for file, lines in sorted(by_file.items()):
        text = Path(file).read_text().split("\n")
        parts.append(f"--- a/{file}\n+++ b/{file}\n")
        parts += [f"@@ -{line},1 +{line},1 @@\n-{text[line - 1]}\n+{text[line - 1]}\n"
                  for line in sorted(lines)]
    return "".join(parts)


def shard_test_set(command):
    """The integration targets a stored shard command runs (`--cargo-arg=--test=`)."""
    prefix = "--cargo-arg=--test="
    return sorted(arg[len(prefix):] for arg in command if arg.startswith(prefix))


def stage_command(surface, mutants, tests, diff, skips=None, halves=False):
    """One stage's command (#705): the shard's features, `--lib` and `tests`, its mutants
    by name and line, in place, so every stage of the shard builds in one tree; `skips`
    the unit-test skip prefixes, the surface's on the tree unless given (the judge gives
    the shard command's, so it reads no tree). `halves` for a pass of mutants the tool lists
    twice (`twins`): it lists each name's two entries, every first copy ahead of every second
    (the walk of the first module path, then of the second), so the first of two slices runs
    each mutant once."""
    args = ["cargo", "mutants", "--no-shuffle", "--features", surface_features(surface)]
    for file in sorted({m["file"] for m in mutants}):
        args += ["--file", file]
    args += ["--cargo-arg=--locked", "--cargo-arg=--lib"]
    args += [f"--cargo-arg=--test={test}" for test in tests]
    args += ["--cargo-test-arg=--"]
    args += [f"--cargo-test-arg=--skip={prefix}"
             for prefix in (test_skips(surface) if skips is None else skips)]
    for mutant in mutants:
        args += ["--re", exact_name(mutant["name"])]
    # `--in-place` conflicts with `--jobs` (cargo-mutants 27.1.0 `main.rs`): in place is one
    # mutant at a time, as `--jobs 1` is.
    limits = timeout_args(surface)
    at = limits.index("--jobs")
    return args + ["--in-diff", str(diff), "--in-place", *limits[:at], *limits[at + 2:],
                   *(HALVES if halves else ())]


# The tool's own selection of the first copy of each mutant it lists twice (`stage_command`).
# It holds while one source alone is compiled under two module paths: with two, the tool may
# list A, A, B, B and the slice 0/2 runs A twice and B never, which the judge refuses as a
# candidate/result mismatch.
HALVES = ("--sharding", "slice", "--shard", "0/2")
# cargo-mutants' exit code when the unmutated baseline fails (27.1.0 `exit_code.rs`,
# `BaselineFailed`): a pass is named a baseline failure on this code alone (#1183); any other
# failing code is the runner's failure.
BASELINE_FAILED_EXIT = 4


# A pass's record files: the tool's `outcomes.json` and its four lists of names.
PASS_LISTS = ("caught.txt", "missed.txt", "timeout.txt", "unviable.txt")


class Unread:
    """What `pass_record` answers for a record file it cannot give whole (#1639): the pass
    (`where`, as its reader names it) and the file (`path`), `missing` or not whole. It holds
    no content and is false, so no reader takes it for an empty pass; as text it is the line
    a reader of a verdict prints or records."""

    def __init__(self, where, path, missing=False):
        self.where, self.path, self.missing = where, Path(path), missing

    def __bool__(self):
        return False

    def file_words(self):
        """The file by its name and what it is: missing, or not whole."""
        return f"its {self.path.name} " + ("is missing" if self.missing else "does not read whole")

    def __str__(self):
        return (f"{self.where}: {self.file_words()}: the pass gives no verdict, and no mutant "
                f"of it is read as judged")


def pass_record(path, where):
    """A pass's record file, whole, or `Unread` (#1639): the one place of this script that
    reads one (`test_nightly_mutants.py` holds every other reader of a file to a list).
    `outcomes.json` is whole as one JSON object whose `outcomes` is a list of entries, each
    the baseline's or a named mutant's with its summary; a list of names (PASS_LISTS) as its
    lines. A file that is missing, empty, cut in its writing or of any other shape holds no
    verdict and no part of it is read as one: the answer is `Unread`, which carries `where`
    (the pass) and the file, and every caller says what it does with it."""
    path = Path(path)
    if path.name != "outcomes.json" and path.name not in PASS_LISTS:
        raise ValueError(f"{path.name} is no record file of a pass")
    try:
        text = path.read_text()
    except FileNotFoundError:
        return Unread(where, path, missing=True)
    except (OSError, ValueError):
        return Unread(where, path)
    if path.name in PASS_LISTS:
        return text.splitlines()
    try:
        outcome = json.loads(text)
    except ValueError:
        return Unread(where, path)
    entries = outcome.get("outcomes") if isinstance(outcome, dict) else None
    if not isinstance(entries, list):
        return Unread(where, path)
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("summary"), str):
            return Unread(where, path)
        scenario = entry.get("scenario")
        if scenario != "Baseline" and not (
                isinstance(scenario, dict) and isinstance(scenario.get("Mutant"), dict)
                and isinstance(scenario["Mutant"].get("name"), str)):
            return Unread(where, path)
    return outcome


def without_entry(planned, entries):
    """The mutants a pass was planned to judge that its record holds no entry for, by name
    and sorted: the one place of this script that says which mutants a pass left without a
    verdict (#1639). `planned` is the list the pass was given (its command's, or its record's
    `mutants`) and is the authority, never the file's own length; `entries` is what was read
    of its file, by name, and `Unread` or None (a file that gave no verdict) holds none. So a
    file that is missing, one that does not read whole and one that reads whole and is short
    are one path, for a pass that ended and for one the deadline stopped: such a mutant is
    not judged (stage one) or not confirmed (stage two), named and counted."""
    held = entries or ()
    return sorted(name for name in set(planned) if name not in held)


def pass_name(out):
    """A pass by the folder of its output, as the shard names it: `stage <s> pass <n>`,
    `re-run <n>`, or the shard's one pass."""
    folder = Path(out).parent if Path(out).name == "mutants.out" else Path(out)
    if folder.parent.parent.name == "stage":
        return f"stage {folder.parent.name} pass {folder.name}"
    if folder.parent.name == "rerun":
        return f"re-run {folder.name}"
    return "the shard's pass"


def stage_entries(out, names, stopped=False):
    """A stage's outcomes for the mutants it was given, by name; another shard's mutant on
    one of its lines (a `StructField` mutant `--re` does not filter) left out. `stopped`, a
    pass the deadline stopped: the tool writes the file after each mutant it finishes and
    none for the one it is interrupted in (27.1.0 `output.rs` `add_scenario_outcome`,
    `cargo.rs`'s `check_interrupted`), so what it holds is the pass's verdicts so far; a file
    the stop cut in its writing holds none (`pass_record`). A stop inside the pass's
    baseline leaves no file (the first is written when the baseline ends, `lab.rs`
    `test_mutants`). `Unread`, never an empty pass,
    for a pass, stopped or not, whose file is missing or does not read whole."""
    outcome = pass_record(out / "outcomes.json", pass_name(out))
    if isinstance(outcome, Unread):
        return outcome
    return {e["scenario"]["Mutant"]["name"]: e for e in outcome["outcomes"]
            if e["scenario"] != "Baseline" and e["scenario"]["Mutant"]["name"] in names
            and (not stopped or e.get("summary") in OUTCOMES)}


def run_stage(where, surface, mutants, tests, environment, name="a stage pass", halves=False,
              catchers=False):
    """One stage pass run and its record; with `catchers` (a probe's shard) the record names
    the tests that caught each mutant the pass caught (`caught_by`), and a pass the deadline
    stops is no loss (#1639): its record says `stopped` and keeps the verdicts the tool wrote
    before the stop (`stage_entries`), the caller stopping the shard or naming the rest.
    Returns the record, the entries, `Unread` where the pass's file gave no verdict (None
    where it read whole), and the mutants of the pass with no entry (`without_entry`): the
    caller names each (not judged in stage one, not confirmed in stage two) and fails the
    shard on an unread file, and on a pass that ended and left a mutant without its entry."""
    where.mkdir(parents=True)
    (where / "lines.diff").write_text(lines_diff(mutants))
    command = stage_command(surface, mutants, tests, where / "lines.diff", halves=halves) + [
        "--output", str(where)]
    print(shlex.join(command), flush=True)
    try:
        code = bounded_run(command, environment, name).returncode
    except TimeBound:
        if not catchers:
            raise
        code = None
    entries = stage_entries(where / "mutants.out", {m["name"] for m in mutants}, code is None)
    lost = entries if isinstance(entries, Unread) else None
    if lost is not None:
        # A pass whose file cannot be read whole gives no verdict and is named.
        print(f"::error::{lost}", flush=True)
        entries = {}
    lacking = without_entry([m["name"] for m in mutants], entries)
    if lacking and lost is None and code is not None:
        # The pass ended, its file reads whole and is short: said here, by name.
        print(f"::error::{pass_name(where / 'mutants.out')} ended with no entry for "
              f"{len(lacking)} of the {plural(len(mutants), 'mutant')} it was given, and each "
              f"has no verdict: {'; '.join(lacking)}", flush=True)
    return {"files": sorted({m["file"] for m in mutants}), "tests": list(tests),
            "mutants": sorted(m["name"] for m in mutants), "command": command,
            "exit_code": code, **({"stopped": True} if code is None else {}),
            **({"halves": True} if halves else {}),
            **({"caught_by": catchers_of(where / "mutants.out", entries)} if catchers
               else {})}, entries, lost, lacking


# libtest's line for a test that failed. It writes a `#[should_panic]` test's line with
# ` - should panic` after its name (`test m::t - should panic ... FAILED`); the name alone
# is the test's.
SHOULD_PANIC = r"(?: - should panic)?"
FAILED_TEST = re.compile(r"^test (\S+)" + SHOULD_PANIC + r" \.\.\. FAILED", re.MULTILINE)


# What a probe's record keeps of the tests that caught a mutant (`caught_by`). The tool's
# `outcomes.json` names no test; its log of the mutant, which is not kept (#781: host paths,
# the whole libtest output), holds libtest's line for each test that failed. cargo stops at
# the binary whose tests failed, so the binary the log ran last is the one that caught the
# mutant. A name is kept only in the form of a unit or an integration test's path, since a
# test's own output can print a line of that shape; CAUGHT_BY_NAMES of them at most are kept,
# sorted by name, with the count of all, so a mutant every test of a module catches stays a
# few names. libtest writes a `#[should_panic]` test's line with ` - should panic` after its
# name; the name alone is kept. The count of all is the failed tests of one binary: the score
# reads a record whose count is past CAUGHT_FAILED_MOST as it reads any other form, as none.
CAUGHT_BY_NAMES = 5
CAUGHT_FAILED_MOST = 1_000_000
CAUGHT_TEST_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_:]{0,255}")
CAUGHT_TEST = re.compile(r"^test (" + CAUGHT_TEST_NAME.pattern + r")" + SHOULD_PANIC
                         + r" \.\.\. FAILED$", re.MULTILINE)
CAUGHT_BINARY = re.compile(r"[A-Za-z0-9_.-]{1,128}")
# The hash cargo appends to a test binary's file name.
BINARY_HASH = re.compile(r"-[0-9a-f]{16}$")


def caught_by(out, entry):
    """The tests that caught a mutant, read from the tool's log of it in the pass whose output
    is `out`: the names of the tests libtest reports failed, sorted, CAUGHT_BY_NAMES of them at
    most, how many failed in all, and the test binary the log ran last, its hash dropped. None
    where the log cannot be read."""
    log = Path(out) / entry["log_path"] if entry.get("log_path") else None
    if log is None or not log.is_file():
        return None
    text = log.read_text(errors="replace")
    failed = sorted(set(CAUGHT_TEST.findall(text)))
    binaries = RUNNING_BINARY.findall(text)
    binary = BINARY_HASH.sub("", binaries[-1]) if binaries else None
    return {"tests": failed[:CAUGHT_BY_NAMES], "failed": len(failed),
            "binary": binary if binary and CAUGHT_BINARY.fullmatch(binary) else None}


def catchers_of(out, entries):
    """`caught_by` for each mutant a pass caught, by name; one whose log cannot be read has
    no entry."""
    found = {name: caught_by(out, entry) for name, entry in sorted(entries.items())
             if entry["summary"] == "CaughtMutant"}
    return {name: tests for name, tests in found.items() if tests is not None}


def read_catcher(value):
    """A record's `caught_by` entry as the score reads it: the same three members in the
    same forms (`caught_by`), the count of all no fewer than its names and no more than
    CAUGHT_FAILED_MOST, or None for anything else, so a record written by a head's own code
    puts no other text on the scoreboard."""
    if not isinstance(value, dict):
        return None
    tests, failed, binary = value.get("tests"), value.get("failed"), value.get("binary")
    if (not isinstance(tests, list) or len(tests) > CAUGHT_BY_NAMES
            or not all(isinstance(t, str) and CAUGHT_TEST_NAME.fullmatch(t) for t in tests)
            or type(failed) is not int or not len(tests) <= failed <= CAUGHT_FAILED_MOST
            or not (binary is None or (isinstance(binary, str)
                                       and CAUGHT_BINARY.fullmatch(binary)))):
        return None
    return {"tests": list(tests), "failed": failed, "binary": binary}


def baseline_failures(out):
    """The tests a pass's unmutated baseline failed and the binary it ran last, read from its
    log (the log itself is not kept, #781)."""
    outcome = pass_record(out / "outcomes.json", pass_name(out))
    if isinstance(outcome, Unread):
        # Names alone are lost, and said: the pass is failed by its code whatever this reads.
        print(f"{outcome.where}: {outcome.file_words()}: no test its baseline failed is "
              f"named", flush=True)
        return {"tests": [], "binary": None}
    base = [e for e in outcome["outcomes"] if e["scenario"] == "Baseline"]
    log = out / base[0]["log_path"] if base and base[0].get("log_path") else None
    if log is None or not log.is_file():
        return {"tests": [], "binary": None}
    text = log.read_text(errors="replace")
    binaries = RUNNING_BINARY.findall(text)
    return {"tests": sorted(set(FAILED_TEST.findall(text))),
            "binary": binaries[-1] if binaries else None}


def staged_run(root, surface, metadata, candidates, environment):
    """The shard's two stages (#705): stage one per set of reaching rows, stage two on its
    survivors with the whole set, then #781's lone re-run of every timeout of either. A
    probe's shard (#1183) judges every mutant in stage one and writes the record before any
    confirmation (`probe_confirmations`)."""
    whole = sorted({*shard_test_set(metadata["command"]), *SURFACE_TESTS.get(surface, ())})
    probe = bool(metadata.get("probe"))
    twin_names = set(metadata.get("twins", ()))
    groups = {}
    for mutant in candidates:
        tests = tuple(metadata["stage_one"].get(mutant["file"], []))
        # A mutant the tool lists twice runs in a pass of its own, by the first of two slices
        # (`HALVES`); a probe's alone holds such names (`run_shard`).
        key = (tests, True) if mutant["name"] in twin_names else (tests,)
        groups.setdefault(key, []).append(mutant)
    stages, timed_out, survivors, status = [], [], [], 0
    metadata["stages"] = stages  # the passes that ended, kept if the deadline stops one
    for index, (key, mutants) in enumerate(sorted(groups.items())):
        tests, halves = key[0], len(key) > 1
        where = root / "stage" / "1" / str(index)
        record, entries, lost, lacking = run_stage(
            where, surface, mutants, tests, environment, f"stage 1 pass {index}", halves,
            catchers=probe)
        stages.append({"stage": 1, "index": index, **record})
        failed = not record.get("stopped") and record["exit_code"] not in (0, 2, 3)
        # A pass whose file gave no verdict (`lost`), or one that ended and left a mutant of
        # its own without an entry, is no empty pass: the shard fails and names each.
        unread = lost is not None or (not record.get("stopped") and bool(lacking))
        if failed or unread:
            status = status or (record["exit_code"] if failed else 1)
            if probe:
                # #1183: a pass that failed judges none of its mutants it did not reach; the
                # shard names them and goes on. One whose unmutated baseline failed (the
                # tool's own exit code for it) is named with the tests that failed.
                if record["exit_code"] == BASELINE_FAILED_EXIT:
                    metadata.setdefault("baseline_failed", []).append(
                        {"stage": 1, "index": index, **baseline_failures(where / "mutants.out")})
                metadata.setdefault("not_judged", []).extend(lacking)
        for mutant in mutants:
            entry = entries.get(mutant["name"])
            if entry:
                JUDGED.add(mutant["name"])
            if entry and entry["summary"] == "MissedMutant":
                survivors.append(mutant)
            elif entry and entry["summary"] == "Timeout":
                timed_out.append((entry, where / "mutants.out"))
        if record.get("stopped"):
            # #1639: the deadline stopped this pass; the verdicts it wrote are the shard's,
            # and `run` names every mutant without one.
            raise TimeBound(f"stage 1 pass {index}")
    metadata["stages"] = stages
    if probe:
        # #1183: stage one is whole and recorded before any confirmation starts.
        metadata["stage_one_done"] = True
        if metadata.get("not_judged"):
            metadata["not_judged"] = sorted(set(metadata["not_judged"]))
        write_json(root / "run.json", metadata)
        confirmed = probe_confirmations(root, surface, metadata, survivors, timed_out,
                                        environment, whole, twin_names)
        return status or confirmed
    write_json(root / "run.json", metadata)
    if status:
        metadata["exit_code"] = status
        write_json(root / "run.json", metadata)
        return status
    if survivors:
        where = root / "stage" / "2" / "0"
        record, entries, lost, lacking = run_stage(where, surface, survivors, whole,
                                                   environment, "stage 2 pass 0")
        stages.append({"stage": 2, "index": 0, **record})
        if record["exit_code"] not in (0, 2, 3):
            status = record["exit_code"]
        elif lost is not None or lacking:
            status = 1  # a survivor without stage two's entry is no survivor caught
        timed_out += [(entries[m["name"]], where / "mutants.out") for m in survivors
                      if m["name"] in entries and entries[m["name"]]["summary"] == "Timeout"]
        missed = any(m["name"] in entries and entries[m["name"]]["summary"] == "MissedMutant"
                     for m in survivors)
    else:
        missed = False
    metadata["exit_code"] = status or (3 if timed_out else 2 if missed else 0)
    write_json(root / "run.json", metadata)
    if status:
        return status
    metadata["reruns"], status = reruns_of(root, timed_out, metadata["command"],
                                           timeout_args(surface), environment)
    write_json(root / "run.json", metadata)
    return status if status not in (0, 2, 3) else metadata["exit_code"]


def fitting_survivors(survivors, twin_names, surface, seconds_left):
    """The most of stage one's survivors, in their order, whose stage two fits inside what
    the deadline leaves (`stage_two_fits`), a survivor the tool lists twice in a pass of its
    own; the rest are not confirmed."""
    chosen = 0
    for count in range(1, len(survivors) + 1):
        part = survivors[:count]
        passes = len({m["name"] in twin_names for m in part})
        if not stage_two_fits(seconds_left, surface, count, passes):
            break
        chosen = count
    return survivors[:chosen], survivors[chosen:]


def probe_confirmations(root, surface, metadata, survivors, timed_out, environment, whole,
                        twin_names):
    """A probe's confirmations in the time its stage one left (#1183): each stage-one
    timeout's lone re-run in its own stage-one set that fits, then stage two on as many
    survivors as fit (stage one's, and each re-run its own set did not catch), then the lone
    re-run on the whole set of each stage-two timeout that fits. A survivor stage two did not
    run, or whose pass the deadline stopped, is not confirmed (`not_confirmed`); a timeout not
    re-run is named (`reruns_not_run`), and so is a mutant re-run in its own set that then
    times out in stage two (each mutant is re-run once). Nothing a confirmation does takes
    back a stage-one verdict. Returns the shard's exit code."""
    status, missed, not_run = 0, False, []
    metadata["reruns"] = []
    own_sets = {entry["scenario"]["Mutant"]["name"]:
                list(metadata["stage_one"].get(entry["scenario"]["Mutant"]["file"], []))
                for entry, _ in timed_out}
    try:
        reruns, rerun_status = reruns_of(
            root, timed_out, metadata["command"], timeout_args(surface), environment, not_run,
            twin_names, own_sets, surface)
        metadata["reruns"] = reruns
    finally:
        if not_run:
            metadata["reruns_not_run"] = list(not_run)
    status = rerun_status if rerun_status not in (0, 2, 3) else 0
    rerun_missed = [{"file": r["file"], "name": r["mutant"],
                     "span": next(e["scenario"]["Mutant"]["span"] for e, _ in timed_out
                                  if e["scenario"]["Mutant"]["name"] == r["mutant"])}
                    for r in metadata["reruns"] if r["rerun"]["outcome"] == "missed"]
    once = {m["name"] for m in rerun_missed}
    survivors = survivors + rerun_missed
    write_json(root / "run.json", metadata)
    # Every stage-one timeout keeps the folder index `reruns_of` gave it, run or skipped, so
    # a stage-two re-run starts past them all and never takes a skipped one's folder.
    left = float("inf") if DEADLINE is None else DEADLINE - time.monotonic()
    chosen, not_confirmed = fitting_survivors(survivors, twin_names, surface, left)
    parts = [part for part in ([m for m in chosen if m["name"] not in twin_names],
                               [m for m in chosen if m["name"] in twin_names]) if part]
    second = []
    for index, part in enumerate(parts):
        halves = part[0]["name"] in twin_names
        where = root / "stage" / "2" / str(index)
        record, entries, lost, lacking = run_stage(
            where, surface, part, whole, environment, f"stage 2 pass {index}", halves,
            catchers=True)
        metadata["stages"].append({"stage": 2, "index": index, **record})
        if record.get("stopped"):
            # #1639: the stop reached this pass; what it judged stands, the rest of it and
            # every later pass are not confirmed.
            not_confirmed += [m for later in parts[index + 1:] for m in later]
        elif record["exit_code"] not in (0, 2, 3):
            status = status or record["exit_code"]
            if record["exit_code"] == BASELINE_FAILED_EXIT:
                metadata.setdefault("baseline_failed", []).append(
                    {"stage": 2, "index": index, **baseline_failures(where / "mutants.out")})
        if lost is not None or (not record.get("stopped") and lacking):
            # A pass whose file gave no verdict, or one that ended and left a survivor of its
            # own without an entry, confirmed nothing and is no empty pass: the shard fails,
            # as in stage one, and each such survivor is named not confirmed below.
            status = status or 1
        not_confirmed += [m for m in part if m["name"] in lacking]
        for mutant in part:
            entry = entries.get(mutant["name"])
            if entry is None:
                continue  # no entry: not confirmed, above (`without_entry`)
            if entry["summary"] == "Timeout" and mutant["name"] in once:
                # Re-run once already, in its own set: it is not re-run a second time.
                not_run.append(mutant["name"])
            elif entry["summary"] == "Timeout":
                second.append((entry, where / "mutants.out"))
            elif entry["summary"] == "MissedMutant":
                missed = True
        if record.get("stopped"):
            break
    if not_confirmed:
        metadata["not_confirmed"] = sorted(m["name"] for m in not_confirmed)
        print(f"{len(not_confirmed)} survivors of stage one not confirmed: stage two did not "
              f"fit before the shard's stop, or its pass gave no verdict", flush=True)
    write_json(root / "run.json", metadata)
    try:
        more, more_status = reruns_of(
            root, second, metadata["command"], timeout_args(surface), environment, not_run,
            twin_names, first=len(timed_out))
        metadata["reruns"] += more
    finally:
        if not_run:
            metadata["reruns_not_run"] = list(not_run)
    status = status or (more_status if more_status not in (0, 2, 3) else 0)
    metadata["exit_code"] = status or (3 if timed_out or second else
                                       2 if missed or not_confirmed else 0)
    write_json(root / "run.json", metadata)
    return metadata["exit_code"]


def package(args):
    """Keep replay evidence, without host metadata or arbitrary test output."""
    dest = args.output / args.run.name
    dest.mkdir(parents=True, exist_ok=True)
    for name in ("run.json", "candidates.json"):
        shutil.copyfile(args.run / name, dest / name)
    for name in ("outcomes.json", "mutants.json"):
        source = args.run / "mutants.out" / name
        if source.exists():
            shutil.copyfile(source, dest / name)
    source = args.run / "mutants.out" / "diff"
    if source.exists():
        shutil.copytree(source, dest / "diff", dirs_exist_ok=True)
    # #781: each lone re-run's outcomes and line, no log: a log carries host paths, the
    # rustc line and the whole libtest output; what a second timeout's log names (the
    # binary, the tests past a minute) is read into `run.json`'s `named` when it ends.
    metadata = json.loads((args.run / "run.json").read_text())
    # #705: each stage's outcomes, lines and mutant diffs, no log, as the pass's.
    for stage in metadata.get("stages", []):
        part = Path("stage") / str(stage["stage"]) / str(stage["index"])
        where, kept = args.run / part, dest / part
        kept.mkdir(parents=True, exist_ok=True)
        # #705: the tool's own `missed.txt` beside its `outcomes.json`, for a probe's reader.
        for source in (where / "mutants.out" / "outcomes.json",
                       where / "mutants.out" / "missed.txt", where / "lines.diff"):
            if not source.exists():
                continue
            if stage.get("stopped") and source.name == "outcomes.json":
                # #1639: a stopped pass's file is kept where it reads whole; one the stop cut
                # in its writing holds no verdict and is left behind, and said.
                cut = pass_record(source, f"stage {stage['stage']} pass {stage['index']}")
                if isinstance(cut, Unread):
                    print(f"{cut.where}: {cut.file_words()}: the stop cut it, and it is not "
                          f"kept", flush=True)
                    continue
            shutil.copyfile(source, kept / source.name)
        if (where / "mutants.out" / "diff").exists():
            shutil.copytree(where / "mutants.out" / "diff", kept / "diff", dirs_exist_ok=True)
    for rerun in metadata.get("reruns", []):
        where, kept = args.run / "rerun" / str(rerun["index"]), dest / "rerun" / str(rerun["index"])
        kept.mkdir(parents=True, exist_ok=True)
        for source in (where / "mutants.out" / "outcomes.json", where / "line.diff"):
            if source.exists():
                shutil.copyfile(source, kept / source.name)
    return 0


# A shard's artifact is named with the run's attempt (`mutants-<label>-attempt-<n>`, from
# `github.run_attempt`), and the score job downloads each into a folder of its own: a re-run of
# a shard's job uploads beside the earlier attempt's, and merged into one folder the two
# attempts' files overwrote each other file by file.
SHARD_ARTIFACT = re.compile(r"^(mutants-.+)-attempt-([1-9][0-9]*)$")


def shard_manifests(root):
    """Every shard's `run.json` under `root`, the run's shard artifacts as downloaded (each in a
    folder of its own, named for the artifact), of each shard the artifact of its highest run
    attempt alone: a shard not re-run keeps its first. That artifact is read whole and alone:
    one holding no record reads as a shard with no evidence and one holding a failure is red,
    and no earlier attempt stands in for either. A `run.json` under no folder of that name (one
    folder of a shard's records, or an artifact named before the attempt) is read as it is."""
    root = Path(root)
    newest = {}
    for child in sorted(root.iterdir()) if root.is_dir() else ():
        named = SHARD_ARTIFACT.match(child.name)
        if named and child.is_dir():
            label, attempt = named.group(1), int(named.group(2))
            if attempt > newest.get(label, (0, ""))[0]:
                newest[label] = (attempt, child.name)
    manifests = []
    for manifest in sorted(root.rglob("run.json")):
        named = SHARD_ARTIFACT.match(manifest.relative_to(root).parts[0])
        if named and newest[named.group(1)][1] != manifest.relative_to(root).parts[0]:
            continue
        manifests.append(manifest)
    return manifests


def identity(mutant):
    return mutant["file"], mutant["name"]


def command_signature(command):
    if not isinstance(command, list) or not all(isinstance(arg, str) for arg in command):
        raise ValueError("invalid command in run metadata")
    args, result = iter(command), []
    for arg in args:
        if arg in ("--shard", "--output"):
            if next(args, None) is None:
                raise ValueError(f"missing value for {arg} in run metadata")
        else:
            result.append(arg)
    return result


def collect(root, expected_shards, floors, planned=None, floor_files=True, floors_judged=True,
            probe=False, part_surfaces=()):
    """The shards' evidence judged; `floors_judged` False for a probe of a diff (#705): its
    files hold only the diff's mutants, so no row is held to a floor, every missed mutant is
    listed (`survivors`), and the evidence's own faults are its errors. A probe of a file
    (`probe`) lists its missed mutants too (#1183). `part_surfaces` the surfaces whose plan
    holds a part of their shards (a probe's bound left the rest out, or its dispatch named
    these alone): such a surface is not complete and its missing shards are no error here,
    its shards held to the plan's by `planned`."""
    errors, rows, seen_runs, seen_mutants, commits = [], {}, set(), set(), set()
    file_surfaces, complete_surfaces = {}, set()
    invalid_surfaces = set()
    commands, methods, timeouts, levels = {}, set(), [], {}
    confirmations, kills, survivors, not_run = set(), [], [], []
    not_confirmed, stage_one_by_shard, no_entry_by_shard = [], {}, {}
    runs = shard_manifests(root)
    for manifest in runs:
        run_error_count = len(errors)
        directory = manifest.parent
        metadata = json.loads(manifest.read_text())
        label = (metadata["surface"], metadata["shard"])
        if label in seen_runs:
            errors.append(f"duplicate run: {label}")
        seen_runs.add(label)
        signature = command_signature(metadata["command"])
        if commands.setdefault(label[0], signature) != signature:
            errors.append(f"{label}: inconsistent mutation or test command across shards")
        level = test_opt_level(metadata)
        if levels.setdefault(label[0], level) != level:
            # #1183: one surface's verdicts and seconds are read at one level.
            errors.append(f"{label}: its tests ran at opt-level {level}, another shard of "
                          f"{label[0]} at {levels[label[0]]}: one score joins no two levels")
            invalid_surfaces.add(label[0])
        commits.add(metadata["commit"])
        methods.add(metadata.get("timeout_rerun"))
        reruns = rerun_evidence(directory, metadata, label, errors)
        for file in metadata["files"]:
            rows.setdefault(file, Counter())
            file_surfaces.setdefault(file, set()).add(metadata["surface"])
        incomplete = metadata.get("incomplete")
        probe_record = bool(metadata.get("probe"))
        # #1183: a probe's shard that did not run to its end (stopped by its deadline,
        # cancelled with its job, or a pass whose baseline failed) keeps every verdict it
        # wrote; what it did not judge is named by the score (`unfinished_shards`).
        partial = probe_record and (incomplete or not metadata.get("finished")
                                    or metadata.get("baseline_failed"))
        if incomplete:
            # #705's six-hour finding: a shard its deadline stopped is no pass, and its
            # surface has no complete figure; the judge says why rather than "unfinished".
            errors.append(f"{label}: incomplete by time: the shard reached its "
                          f"{incomplete.get('deadline_minutes')}-minute deadline in "
                          f"{incomplete.get('reached_in')}; "
                          + (f"a probe's plan needs more shards of {label[0]} (`probe_count` "
                             f"by PROBE_RECORDED_SECONDS)" if probe_record else
                             f"a complete run needs more shards of {label[0]} "
                             f"(`derived_shards`)"))
            invalid_surfaces.add(label[0])
            if not probe_record:
                continue
        elif metadata.get("exit_code") not in (0, 2, 3) and not metadata.get("baseline_failed"):
            errors.append(f"{label}: runner failed or unfinished ({metadata.get('exit_code')})")
        candidates = json.loads((directory / "candidates.json").read_text())
        if not candidates and metadata.get("empty") and metadata.get("exit_code") == 0:
            continue  # an incremental shard with nothing to mutate (cut 7)
        if not candidates:
            errors.append(f"{label}: no mutation candidates")
        expected = {identity(m) for m in candidates}
        if len(expected) != len(candidates):
            errors.append(f"{label}: duplicate candidates")
        for mutant in candidates:
            if mutant["file"] not in metadata["files"]:
                errors.append(f"{label}: candidate outside the source file inventory")
            rows.setdefault(mutant["file"], Counter())["generated"] += 1
        confirmations.add(metadata.get("confirmation", 1))
        if metadata.get("confirmation") is not None:
            if metadata["confirmation"] != CONFIRMATION_STAGES:
                errors.append(f"{label}: unknown confirmation {metadata['confirmation']!r}")
                invalid_surfaces.add(label[0])
                continue
            if reruns is None:
                errors.append(f"{label}: two stages without the lone re-run (#705, #781)")
                invalid_surfaces.add(label[0])
                continue
            own_missed, lacking = set(), set()
            results = staged_results(directory, metadata, candidates, label, errors,
                                     own_missed, lacking)
            if probe_record and lacking:
                no_entry_by_shard[f"{label[0]} {label[1]}"] = sorted(lacking)
            if probe_record:
                stage_one_by_shard[f"{label[0]} {label[1]}"] = len(results)
            # A probe's record names the tests that caught each mutant, by the stage that
            # caught it (`caught_by`); a kill no record names tests for has none here.
            catchers = {"one": {}, "two": {}}
            for stage in metadata.get("stages", []) if probe_record else ():
                held = stage.get("caught_by")
                catchers[{1: "one", 2: "two"}.get(stage.get("stage"), "one")].update(
                    held if isinstance(held, dict) else {})
            for key in sorted(identity(m) for m, _, _ in results.values()):
                if key in seen_mutants:
                    errors.append(f"duplicate mutant: {key}")
                seen_mutants.add(key)
            for name, (mutant, entry, stage) in sorted(results.items()):
                kind = OUTCOMES.get(entry["summary"])
                if kind is None:
                    errors.append(f"{label}: unexpected outcome {entry['summary']}")
                    continue
                final = kind
                timed_out_in = None
                catcher = read_catcher(catchers.get(stage, {}).get(name))
                if probe_record and name in own_missed:
                    # Its re-run in its own set missed it: its verdict is stage two's. A miss
                    # recorded for a mutant stage one did not time out is not in
                    # `own_missed`: its record stays, and is refused below as a lone re-run
                    # of a mutant its pass did not time out.
                    reruns.pop(identity(mutant), None)
                if stage == NOT_CONFIRMED:
                    # #1183: a survivor stage two did not run is no missed mutant.
                    final = "not_confirmed"
                    not_confirmed.append({"surface": label[0], "shard": label[1],
                                          "file": mutant["file"], "mutant": name,
                                          "line": mutant["span"]["start"]["line"],
                                          "end_line": mutant["span"].get(
                                              "end", mutant["span"]["start"])["line"]})
                elif kind == "timeout":
                    rerun = reruns.pop(identity(mutant), None)
                    if rerun is None and probe_record:
                        # #1183: a probe's shard re-runs a timeout alone only when the re-run
                        # fits inside its deadline (`rerun_fits`); otherwise, or where the
                        # shard did not reach it, TIMEOUT, NOT RE-RUN, named on the scoreboard.
                        not_run.append({"surface": label[0], "shard": label[1],
                                        "file": mutant["file"], "mutant": name})
                    elif rerun is None:
                        errors.append(f"{label}: timeout without its lone re-run: {name}")
                        continue
                    else:
                        whole_set = sorted({*shard_test_set(metadata["command"]),
                                            *SURFACE_TESTS.get(metadata["surface"], ())})
                        if rerun.get("stage") == 1 and stage != "one":
                            errors.append(f"{label}: lone re-run of {name} in a stage-one set "
                                          f"for a timeout of stage two")
                            continue
                        if (rerun.get("stage") != 1
                                and sorted(shard_test_set(rerun["command"])) != whole_set):
                            errors.append(f"{label}: lone re-run of {name} runs less than the "
                                          f"shard's whole set (#705)")
                            continue
                        final, timed_out_in, stage = rerun["outcome"], stage, "rerun"
                        catcher = (read_catcher((rerun.get("rerun") or {}).get("caught_by"))
                                   if probe_record else None)
                        if final == "timeout":
                            timeouts.append(timeout_row(label, rerun))
                rows.setdefault(mutant["file"], Counter())[final] += 1
                if final == "missed":
                    survivors.append({"file": mutant["file"], "mutant": name, "stage": stage,
                                      "line": mutant["span"]["start"]["line"],
                                      "end_line": mutant["span"].get(
                                          "end", mutant["span"]["start"])["line"]})
                if final == "caught":
                    rows[mutant["file"]][f"caught_stage_{stage}"] += 1
                    kills.append({"file": mutant["file"], "mutant": name, "stage": stage,
                                  **({"timed_out_in": timed_out_in} if timed_out_in else {}),
                                  **({"caught_by": catcher} if catcher is not None else {})})
            for _, name in sorted(reruns):
                errors.append(f"{label}: a lone re-run of a mutant its pass did not time out: {name}")
            if {identity(m) for m, _, _ in results.values()} != expected and not partial:
                errors.append(f"{label}: candidate/result mismatch ({len(expected)} planned, "
                              f"{len(results)} tested)")
            if len(errors) != run_error_count:
                invalid_surfaces.add(label[0])
            continue
        outcome_path = directory / "outcomes.json"
        if not outcome_path.exists():
            outcome_path = directory / "mutants.out" / "outcomes.json"
        if not outcome_path.exists():
            errors.append(f"{label}: missing outcomes.json")
            invalid_surfaces.add(label[0])
            continue
        outcome = pass_record(outcome_path, f"{label}")
        if isinstance(outcome, Unread):
            errors.append(str(outcome))
            invalid_surfaces.add(label[0])
            continue
        if outcome.get("cargo_mutants_version") != "27.1.0":
            errors.append(f"{label}: unexpected cargo-mutants version")
        if not outcome.get("end_time"):
            errors.append(f"{label}: incomplete run")
        actual, baselines, totals = set(), 0, Counter()
        for entry in outcome["outcomes"]:
            scenario = entry["scenario"]
            if scenario == "Baseline":
                baselines += 1
                if entry["summary"] != "Success":
                    errors.append(f"{label}: baseline failed")
                continue
            mutant = scenario["Mutant"]
            key = identity(mutant)
            if key in seen_mutants:
                errors.append(f"duplicate mutant: {key}")
            seen_mutants.add(key)
            actual.add(key)
            kind = OUTCOMES.get(entry["summary"])
            if kind is None:
                errors.append(f"{label}: unexpected outcome {entry['summary']}")
                continue
            totals[kind] += 1
            final = kind
            if reruns is not None and kind == "timeout":
                # #781: the lone re-run's outcome is the mutant's; none, the method not run.
                rerun = reruns.pop(key, None)
                if rerun is None:
                    errors.append(f"{label}: timeout without its lone re-run: {mutant['name']}")
                    continue
                final = rerun["outcome"]
                if final == "timeout":
                    timeouts.append(timeout_row(label, rerun))
            rows.setdefault(mutant["file"], Counter())[final] += 1
        if baselines != 1:
            errors.append(f"{label}: expected one successful baseline, found {baselines}")
        for _, name in sorted(reruns or ()):
            errors.append(f"{label}: a lone re-run of a mutant its pass did not time out: {name}")
        if actual != expected:
            errors.append(f"{label}: candidate/result mismatch ({len(expected)} planned, {len(actual)} tested)")
        if outcome["total_mutants"] != len(actual):
            errors.append(f"{label}: total_mutants mismatch")
        for kind in OUTCOMES.values():
            if outcome[kind] != totals[kind]:
                errors.append(f"{label}: {kind} count mismatch")
        if len(errors) != run_error_count:
            invalid_surfaces.add(label[0])
    for surface in {s for s, _ in seen_runs}:
        shards = {tuple(map(int, shard.split("/"))) for s, shard in seen_runs if s == surface}
        denominators = {n for _, n in shards}
        if (surface not in invalid_surfaces and len(denominators) == 1
                and shards == {(i, n) for n in denominators for i in range(n)}):
            complete_surfaces.add(surface)
        elif surface not in part_surfaces or len(denominators) != 1:
            errors.append(f"{surface}: incomplete or inconsistent shards {sorted(shards)}")
    if expected_shards:
        wanted = {(s, f"{i}/{expected_shards}")
                  for s in SURFACES for i in range(expected_shards)}
        if seen_runs != wanted:
            errors.append(f"missing or unexpected shards: {sorted(wanted ^ seen_runs)}")
    if planned is not None and seen_runs != planned:
        errors.append(f"missing or unexpected shards against the plan: {sorted(planned ^ seen_runs)}")
    if not runs:
        errors.append("no mutation runs found")
    if len(commits) != 1:
        errors.append("results must describe exactly one source commit")
    if len(methods) > 1:
        errors.append("shards judged under different timeout rules (#781): "
                      "some ran the lone re-run, some did not")
    if len(confirmations) > 1:
        errors.append("shards confirmed under different rules (#705): "
                      "some in two stages, some in one pass")
    rerun_rule = methods == {TIMEOUT_RERUN}
    staged = confirmations == {CONFIRMATION_STAGES}
    complete = not errors

    def viable_of(counts):
        # #781: a mutant that timed out twice is outside the denominator; evidence before
        # the method (no mark) keeps its rule, the timeout counted as not caught.
        return counts["caught"] + counts["missed"] + (0 if rerun_rule else counts["timeout"])

    surface_viable = Counter()
    for file, counts in rows.items():
        for surface in file_surfaces.get(file, ()):
            surface_viable[surface] += viable_of(counts)
    files = []
    for file, counts in sorted(rows.items()):
        scope_complete = file_surfaces.get(file, set()) <= complete_surfaces
        viable = viable_of(counts)
        override = floors.get(file, {})
        floor = override.get("percent", GATE_FLOOR)
        if type(floor) is not int or not 0 <= floor <= 100:
            raise ValueError(f"invalid floor for {file}")
        if floor < GATE_FLOOR and not override.get("issue", "").startswith(ISSUE_PREFIX):
            raise ValueError(f"lower floor for {file} needs its improvement issue")
        score = 100 * counts["caught"] / viable if viable else None
        passed = viable > 0 and 100 * counts["caught"] >= floor * viable
        if counts["generated"] == 0:
            passed = None
        # Every generated mutant unviable (a replacement the compiler refuses):
        # nothing a test can catch, so no score, unless the file's surface has
        # no viable mutant at all, which reads as a broken build and fails.
        # #781 (the keeper's word of 2026-11-04 16:1xZ): every judged mutant timed out
        # twice, the oracle unable to read the file: UNJUDGED, never NO VIABLE MUTANTS
        # (the compiler's label), its mutants in the timeout table. The keeper's word of
        # 16:2xZ: wherever the night enforces a number for a file, it fails closed. Here
        # every measured file has one, its `mutation_floors` entry or else GATE_FLOOR
        # (a gate path's, and every file elsewhere's default), so a timeout-only file
        # fails; UNJUDGED and green is left to a carried row (`merge`), whose figure
        # the night reds nowhere.
        unjudged = (rerun_rule and counts["generated"] > 0 and viable == 0
                    and counts["timeout"] > 0)
        vacuous = (counts["generated"] > 0 and viable == 0 and file not in floors
                   and not unjudged
                   and all(surface_viable[s] > 0 for s in file_surfaces.get(file, ())))
        if vacuous:
            passed = None
        if not scope_complete or not floors_judged:
            passed = None
        row = {"file": file, **{k: counts[k] for k in ("generated", *OUTCOMES.values())},
               "viable": viable, "score_percent": score, "floor_percent": floor,
               "issue": override.get("issue"), "passed": passed,
               "scope_complete": scope_complete, "no_viable": vacuous,
               **({"unjudged": True} if unjudged else {}),
               **({"not_confirmed": counts["not_confirmed"]} if counts["not_confirmed"] else {}),
               **({"caught_by_stage": {stage: counts[f"caught_stage_{stage}"]
                                       for stage in ("one", "two", "rerun")}}
                  if staged else {})}
        files.append(row)
        if passed is False and unjudged:
            errors.append(f"floor has no measured file: {file}")
        elif passed is False:
            errors.append(f"{file}: below {floor}% or no viable mutants")
    for file in floors if floor_files else ():
        if (file not in rows or rows[file]["generated"] == 0 or viable_of(rows[file]) == 0
                or not file_surfaces.get(file, set()) <= complete_surfaces):
            if f"floor has no measured file: {file}" not in errors:
                errors.append(f"floor has no measured file: {file}")
    return {"schema_version": 1, "cargo_mutants_version": "27.1.0",
            "commits": sorted(commits), "complete": complete,
            "timeout_rule": "rerun" if rerun_rule else "counted",
            "timeouts": sorted(timeouts, key=lambda r: (r["file"], r["mutant"])),
            "confirmation": "two stages" if staged else "one pass",
            **({"stage_kills": sorted(kills, key=lambda r: (r["file"], r["mutant"]))}
               if staged else {}),
            **({} if floors_judged and not probe else {"survivors": sorted(
                survivors, key=lambda r: (r["file"], r["line"], r["mutant"]))}),
            **({"reruns_not_run": sorted(not_run, key=lambda r: (r["file"], r["mutant"]))}
               if not_run else {}),
            **({"not_confirmed": sorted(not_confirmed,
                                        key=lambda r: (r["file"], r["line"], r["mutant"]))}
               if not_confirmed else {}),
            **({"stage_one_by_shard": stage_one_by_shard} if stage_one_by_shard else {}),
            **({"no_entry_by_shard": no_entry_by_shard} if no_entry_by_shard else {}),
            "test_opt_levels": dict(sorted(levels.items())),
            "files": files, "errors": errors, "passed": not errors}


def stage_outcome(directory, stage, label, errors, probe=False):
    """A stage's entries by mutant name, its run checked: None when it cannot be read. In a
    probe's record (`probe`) a pass the deadline stopped (`stopped`, #1639) gives the
    verdicts the tool wrote before the stop; its file without an end time and its mutants
    without an entry are no fault of the pass (the shard names them). A pass, stopped or not,
    whose file is missing or does not read whole (`pass_record`) gives no verdict and is
    an error that names the pass and the file, never a pass that judged nothing: its mutants
    stay as they stood before it (not judged in stage one, not confirmed in stage two)."""
    where = directory / "stage" / str(stage["stage"]) / str(stage["index"])
    name = f"{label}: stage {stage['stage']} pass {stage['index']}"
    path = where / "outcomes.json"
    if not path.exists():
        path = where / "mutants.out" / "outcomes.json"
    stopped = bool(stage.get("stopped"))
    if stopped and not probe:
        errors.append(f"{name}: a stopped pass in a record that is no probe's")
    if stopped and stage.get("exit_code") is not None:
        errors.append(f"{name}: a stopped pass with an exit code ({stage.get('exit_code')})")
    if not stopped and stage.get("exit_code") not in (0, 2, 3):
        errors.append(f"{name} failed ({stage.get('exit_code')})")
    outcome = pass_record(path, name)
    if isinstance(outcome, Unread):
        errors.append(str(outcome))
        return None
    if outcome.get("cargo_mutants_version") != "27.1.0" or not (stopped or outcome.get("end_time")):
        errors.append(f"{name} unfinished or another tool")
    baselines = [e["summary"] for e in outcome["outcomes"] if e["scenario"] == "Baseline"]
    if baselines != ["Success"] and not (stopped and baselines == []
                                         and len(outcome["outcomes"]) == 0):
        errors.append(f"{name}: expected one successful baseline")
    given, found = set(stage["mutants"]), {}
    for entry in outcome["outcomes"]:
        if entry["scenario"] == "Baseline":
            continue
        mutant = entry["scenario"]["Mutant"]
        if mutant["name"] not in given:
            continue  # another shard's mutant on one of its lines (`stage_entries`)
        if mutant["name"] in found:
            errors.append(f"{name} ran {mutant['name']} twice")
        if stopped and entry.get("summary") not in OUTCOMES:
            continue
        found[mutant["name"]] = entry
    if set(found) != given and not stopped:
        errors.append(f"{name}: {len(given)} given, {len(found)} tested")
    return found


# A probe's survivor of stage one that stage two did not confirm (#1183): its stage in the
# judge's results and its fate on the scoreboard, SURVIVED STAGE ONE, NOT CONFIRMED.
NOT_CONFIRMED = "unconfirmed"
# A probe of a diff's error for the mutants its confirmations left alive.
MISSED_WORDS = "MISSED (confirmed)"


def staged_results(directory, metadata, candidates, label, errors, own_missed=None,
                   lacking=None):
    """#705: each candidate's (mutant, outcome, stage) from a staged shard's evidence:
    stage one's verdict, or for a mutant stage one did not catch stage two's, its set the
    shard's whole set; a timeout of either is the lone re-run's (`collect`). In a probe's
    shard `own_missed`, where given, receives the stage-one timeouts whose re-run in their own
    set missed them (`missed_in_own_set` of those that timed out in stage one); `lacking`,
    where given, the shard's mutants each stage-one pass was given and holds no entry for
    (`without_entry`: its record's `mutants` less what `stage_outcome` read, the file unread
    or short, the pass stopped or ended): not judged, by name."""
    by_name = {m["name"]: m for m in candidates}
    whole = sorted({*shard_test_set(metadata["command"]),
                    *SURFACE_TESTS.get(metadata["surface"], ())})
    sets = metadata.get("stage_one", {})
    ones = [s for s in metadata.get("stages", []) if s["stage"] == 1]
    seconds = [s for s in metadata.get("stages", []) if s["stage"] == 2]
    if any(s["stage"] not in (1, 2) for s in metadata.get("stages", [])):
        errors.append(f"{label}: a stage other than one or two")
    skips = [arg for arg in metadata["command"] if arg.startswith("--cargo-test-arg=--skip=")]
    skips = [arg[len("--cargo-test-arg=--skip="):] for arg in skips]
    for stage in metadata.get("stages", []):
        # Each pass's command is the one its record derives: its mutants, binaries, the
        # surface's features and limits and the shard's skips; only its paths may differ.
        expected = stage_command(metadata["surface"],
                                 [by_name[m] for m in stage["mutants"] if m in by_name],
                                 stage["tests"], Path("lines.diff"), skips,
                                 bool(stage.get("halves")))
        if command_form(stage["command"]) != command_form(expected):
            errors.append(f"{label}: stage {stage['stage']} pass {stage['index']}: its "
                          f"command is not its record's")
    results, given = {}, Counter()
    for stage in ones:
        given.update(stage["mutants"])
        name = f"{label}: stage 1 pass {stage['index']}"
        if not set(stage["tests"]) <= set(whole):
            errors.append(f"{name} runs a binary outside the shard's set: "
                          f"{sorted(set(stage['tests']) - set(whole))}")
        for mutant in stage["mutants"]:
            if mutant in by_name and sorted(sets.get(by_name[mutant]["file"], [])) != sorted(
                    stage["tests"]):
                errors.append(f"{name} ran {mutant} by another file's reaching rows")
        found = stage_outcome(directory, stage, label, errors, bool(metadata.get("probe")))
        if lacking is not None:
            lacking.update(without_entry([m for m in stage["mutants"] if m in by_name], found))
        for mutant, entry in (found or {}).items():
            results[mutant] = (entry, "one")
    for mutant, count in sorted(given.items()):
        if count > 1:
            errors.append(f"{label}: {mutant} in {count} stage-one passes")
    if set(given) != set(by_name):
        errors.append(f"{label}: stage one gave {len(set(given) & set(by_name))} of the "
                      f"shard's {len(by_name)} mutants"
                      + (f" and {len(set(given) - set(by_name))} outside it"
                         if set(given) - set(by_name) else ""))
    survivors = sorted(m for m, (e, _) in results.items() if e["summary"] == "MissedMutant")
    probe = bool(metadata.get("probe"))
    if probe:
        # A stage-one timeout its own set's re-run did not catch is a survivor of stage one
        # (`own_missed`, filled for the caller). Only a timeout: a miss recorded for a
        # mutant stage one caught, missed or found unviable makes it no survivor, and its
        # record is left to the caller to refuse.
        timed_out = {m for m, (e, _) in results.items() if e["summary"] == "Timeout"}
        own = missed_in_own_set(metadata) & timed_out
        if own_missed is not None:
            own_missed.update(own)
        survivors = sorted({*survivors, *own})
    if probe:
        # #1183: a probe's stage two runs on the survivors that fit, in a pass for the plain
        # ones and one for those the tool lists twice; a survivor it did not run is not
        # confirmed, never missed.
        ran = [m for stage in seconds for m in stage["mutants"]]
        if len(ran) != len(set(ran)) or not set(ran) <= set(survivors):
            errors.append(f"{label}: stage two ran mutants other than stage one's survivors")
        if len(seconds) > 2:
            errors.append(f"{label}: {len(seconds)} stage-two passes")
        stated = set(metadata.get("not_confirmed") or ())
        if metadata.get("finished") and not set(survivors) <= set(ran) | stated:
            errors.append(f"{label}: a survivor of stage one neither confirmed nor named "
                          f"as not confirmed")
    else:
        if len(seconds) > 1:
            errors.append(f"{label}: {len(seconds)} stage-two passes")
        if survivors and not seconds:
            errors.append(f"{label}: {len(survivors)} stage-one survivors and no stage two")
        for stage in seconds:
            if sorted(stage["mutants"]) != survivors:
                errors.append(f"{label}: stage two ran {len(stage['mutants'])} mutants, "
                              f"not stage one's {len(survivors)} survivors")
    for stage in seconds:
        if sorted(stage["tests"]) != whole:
            errors.append(f"{label}: stage two runs {len(stage['tests'])} binaries, not the "
                          f"shard's whole set of {len(whole)}")
        found = stage_outcome(directory, stage, label, errors, probe)
        for mutant, entry in (found or {}).items():
            if mutant in survivors:
                results[mutant] = (entry, "two")
    if probe:
        # A survivor with no entry of stage two (no pass ran it, or its pass's file is unread
        # or short) is not confirmed.
        confirmed = {m for m in survivors if results[m][1] == "two"}
        for mutant in without_entry(survivors, confirmed):
            results[mutant] = (results[mutant][0], NOT_CONFIRMED)
    return {m: (by_name[m], entry, stage) for m, (entry, stage) in results.items()
            if m in by_name}


def command_form(command):
    """A stage command's arguments as a multiset, the values of `--in-diff` and `--output`
    (its run's paths) dropped: two passes of one record compare equal by it."""
    args, kept = iter(command), Counter()
    for arg in args:
        if arg in ("--in-diff", "--output"):
            next(args, None)
        else:
            kept[arg] += 1
    return kept


def rerun_evidence(directory, metadata, label, errors):
    """#781: a marked shard's lone re-runs by mutant, each its own run checked; None for a
    shard before the method, judged by the old rule."""
    if metadata.get("timeout_rerun") is None:
        return None
    if metadata["timeout_rerun"] != TIMEOUT_RERUN:
        errors.append(f"{label}: unknown timeout method {metadata['timeout_rerun']!r}")
        return {}
    found = {}
    for rerun in metadata.get("reruns", []):
        key, where = (rerun["file"], rerun["mutant"]), directory / "rerun" / str(rerun["index"])
        if key in found:
            errors.append(f"{label}: two lone re-runs of {rerun['mutant']}")
        if rerun.get("exit_code") not in (0, 2, 3):
            errors.append(f"{label}: lone re-run of {rerun['mutant']} failed "
                          f"({rerun.get('exit_code')})")
        path = where / "outcomes.json"
        if not path.exists():
            path = where / "mutants.out" / "outcomes.json"
        if not path.exists():
            errors.append(f"{label}: lone re-run of {rerun['mutant']} has no outcomes.json")
            continue
        outcome = pass_record(path, f"{label}: lone re-run of {rerun['mutant']}")
        if isinstance(outcome, Unread):
            errors.append(str(outcome))
            continue
        if outcome.get("cargo_mutants_version") != "27.1.0" or not outcome.get("end_time"):
            errors.append(f"{label}: lone re-run of {rerun['mutant']} unfinished or another tool")
        baselines = [e for e in outcome["outcomes"] if e["scenario"] == "Baseline"]
        if [e["summary"] for e in baselines] != ["Success"]:
            errors.append(f"{label}: lone re-run of {rerun['mutant']} has no re-timed baseline")
        mutants = [e for e in outcome["outcomes"] if e["scenario"] != "Baseline"]
        if len(mutants) != 1 or identity(mutants[0]["scenario"]["Mutant"]) != key:
            errors.append(f"{label}: lone re-run of {rerun['mutant']} did not run it alone")
            continue
        kind = OUTCOMES.get(mutants[0]["summary"])
        if kind is None or kind == "unviable" or kind != rerun["rerun"]["outcome"]:
            errors.append(f"{label}: lone re-run of {rerun['mutant']} reads "
                          f"{mutants[0]['summary']}, its record {rerun['rerun']['outcome']}")
            continue
        if rerun.get("stage") is not None and not stage_one_rerun_is_its_record(
                metadata, rerun):
            errors.append(f"{label}: lone re-run of {rerun['mutant']} in its own set is not "
                          f"its record's (a probe's shard, the file's reaching rows, the "
                          f"stage's command for it alone)")
            continue
        found[key] = {**rerun, "outcome": kind, "surface": label[0], "shard": label[1]}
    return found


def stage_one_rerun_is_its_record(metadata, rerun):
    """A re-run in a stage-one set (`STAGE_ONE_RERUN_METHOD`) is a probe's, stage one's, its
    set its file's reaching rows, and its command the stage's for that mutant alone with the
    shard's skips; only its paths may differ."""
    if not metadata.get("probe") or rerun.get("stage") != 1:
        return False
    if bool(rerun.get("halves")) != (rerun["mutant"] in set(metadata.get("twins", ()))):
        return False
    tests = metadata.get("stage_one", {}).get(rerun["file"], [])
    if sorted(rerun.get("tests", [])) != sorted(tests):
        return False
    skips = [arg[len("--cargo-test-arg=--skip="):] for arg in metadata["command"]
             if arg.startswith("--cargo-test-arg=--skip=")]
    expected = stage_command(metadata["surface"], [{"file": rerun["file"],
                                                    "name": rerun["mutant"]}],
                             rerun.get("tests", []), Path("line.diff"), skips,
                             bool(rerun.get("halves")))
    return command_form(rerun["command"]) == command_form(expected)


def missed_in_own_set(metadata):
    """The names a probe's records give a re-run in their own stage-one set that did not
    catch them: for those stage one timed out, survivors of stage one, for stage two to
    confirm (`staged_results`); for any other, a record the judge refuses."""
    return {r["mutant"] for r in metadata.get("reruns", [])
            if r.get("stage") == 1 and (r.get("rerun") or {}).get("outcome") == "missed"}


def timeout_row(label, rerun):
    """A mutant that timed out twice: its own row, with both passes and the method."""
    named = rerun["rerun"].get("named") or {}
    return {"file": rerun["file"], "mutant": rerun["mutant"],
            "shard": f"{label[0]} {label[1]}", "method": rerun["method"],
            "pass_seconds": rerun["pass"]["seconds"],
            "rerun_seconds": rerun["rerun"]["seconds"],
            "pass_limit": rerun["pass"].get("test_timeout"),
            "rerun_limit": rerun["rerun"].get("test_timeout"),
            "binary": named.get("binary"), "tests": named.get("tests", [])}


# Cut 7 (the keeper's speed line, the owner's word of 2026-11-02): a file's score
# moves only when the file, the tests that reach it or the build that runs them
# changes, so the nightly mutates the files the reach rule names since the last
# complete run and carries every other figure with its run's id and sha.
#
# The complete run's shards, one job each on its own runner. Minutes per
# mutant, from run 41347058507's shards (the scoped step's minutes over the
# shard's mutants, at 42a74f1b): script 130/515, BEEF 37/187, Merkle 3/25, wire
# 19.5/198, substrates 36.5/286; 901 shard-minutes in all, shared out by the
# largest remainder with one shard at least: about 47, 50, 11, 39 and 49 minutes.
# Since #685 each shard runs its files' sets (the direct reading, the keeper's word of
# 11-03 16:1xZ), and `complete_split` sets the shards (#703's second fold, 2026-11-03):
# the method, the record's own (SLOT_LIMIT's twenty shared out by the slope's estimate:
# floors, one shard at least, then the largest remainders), run over the direct
# reading's sets on the fold's tip (ESTIMATE_TARGETS: 136, 104, 104, 134 and 134
# targets at f7ea87ae), whose estimate is 1,585, 520, 63, 599 and 902 shard-minutes,
# 3,669 in all, gives 8, 3, 1, 3 and 5; then the ceiling: no shard's two-part estimate
# past SHARD_CEILING_MINUTES, the job's 360 with a margin, so a surface takes the
# method's count or its two-part minutes over 300 rounded up, whichever is more
# (1,880, 693, 90, 852 and 2,203: 7, 3, 1, 3 and 8). That is 8, 3, 1, 3 and 8,
# twenty-three shards: about 198, 173, 63, 200 and 113 minutes a shard by the slope,
# 235, 231, 90, 284 and 275 in two parts. The fold before kept the callers' level's
# 9, 3, 1, 3 and 4 (5,237 shard-minutes then), which the method does not give over
# 3,669 and which put the substrates shards at 551 minutes in two parts; the old
# 11, 3, 1, 2 and 3 put wire and substrates past the job's 360 by the slope.
SLOT_LIMIT = 20
# #907 line 4 adds the identity surface, its figures one host's run of its five files
# (about 40 s a mutant at 7 targets beside `--lib`, 234 mutants, 10 survivors and
# timeouts) and its set the direct reading's 53 targets at the fold's tip, until a
# hosted complete run records its own: it takes one shard and moves no other count.
# #705's fold (2026-12-01): the BEEF surface takes four shards, one more than the method
# gives over ESTIMATE_TARGETS. Its set has grown since the fold's tip (254 targets on
# `beta` at fa0697ae, 256 at 49e2e4d1, 104 then), and over the set as it is the slope
# estimates its complete run at 1,081 shard-minutes (1,088 at 49e2e4d1): 360 a shard at
# three, the job's 360, so the estimate's own test refused shard 0/3 on every run; at
# four, 272 (green to 349 targets). The script surface takes nine, one more than the
# method gives, for the same reason before it fails: 261 targets on `beta` at 49e2e4d1
# (136 then), its eight shards 359 minutes each by the slope, one minute under the job's
# 360; at nine, 319 (green to 296 targets). Re-running the method over every surface's
# set as it is gives 36 shards (12, 6, 1, 5, 11, 1, the two-part ceiling deciding), a
# change of the run's cost left to a decision of its own; the record of 2026-11-04 ran
# the BEEF shards in 127 to 147 minutes at three.
# Since then a complete run's counts follow each surface's set as it stands
# (`complete_shards`, read by `shard_matrix`): COMPLETE_SHARDS at least, each surface
# raised until no shard's slope estimate or two-part estimate passes
# SHARD_CEILING_MINUTES, so a test binary added to a set raises its surface's count where
# it must. COMPLETE_SHARDS stays the method's reading at ESTIMATE_TARGETS with the raise
# below: the complete run's floor, the night's cap on its shards and `derived_shards`'
# figure for a surface it holds no measurement of.
SLOPE_RAISED = {"script": 9, "beef": 4}
COMPLETE_SHARDS = {"script": 9, "beef": 4, "merkle": 1, "wire": 3, "substrates": 8,
                   "identity": 1, "numbers": 1}
# #514: the number surface runs the library's unit tests alone (`LIB_ONLY_SURFACES`), no
# integration binary.
ESTIMATE_TARGETS = {"script": 136, "beef": 104, "merkle": 104, "wire": 134, "substrates": 134,
                    "identity": 53, "numbers": 0}
SHARD_CEILING_MINUTES = 300
# #514: no run has measured the number surface; it takes the script surface's rate, its
# library unit tests the script's own at no integration binary.
MINUTES_PER_MUTANT = {"script": 0.25, "beef": 0.20, "merkle": 0.12, "wire": 0.10,
                      "substrates": 0.13, "identity": 0.67, "numbers": 0.25}
# Those rates are at that run's selections (42a74f1b: the script surface's five
# named targets and 27 `tests/script_*.rs`); since #685 a shard runs its files'
# sets (104 to 136 targets at 2d3f5fd1), and a mutant's minutes move with the
# count of targets its shard builds and runs: the run's own slope, script against
# wire, (0.25 - 0.10) / (32 - 3), about 0.005 minutes a target, which one host's
# rebuild after a one-line change matches (13 s for 45 targets, 63 s for 221:
# 0.28 s a target; docs/lanes/fix-685.md).
SELECTION_AT_RATES = {"script": 32, "beef": 5, "merkle": 3, "wire": 3, "substrates": 2,
                      "identity": 7, "numbers": 0}
MINUTES_PER_TARGET = 0.005
# The slope is a line through two points (script and wire) that the other three
# surfaces miss (BEEF 0.20 at 5 targets, Merkle 0.12 at 3, substrates 0.13 at 2), not
# a validated rate; the box's multisig run measured 0.845 minutes a mutant where it
# gives 0.77. Read in two parts instead: every mutant rebuilds each target more (0.28 s
# a target) and each survivor runs it (0.64 s a target, the Studio's, likely an upper
# reading), at run 41347058507's survivor shares; the ceiling is set on this reading.
REBUILD_SECONDS_PER_TARGET = 0.28
SURVIVOR_SECONDS_PER_TARGET = 0.64
SURVIVOR_SHARE = {"script": 0.16, "beef": 0.25, "merkle": 0.28, "wire": 0.26,
                  "substrates": 0.84, "identity": 0.04, "numbers": 0.16}
# A complete run's mutants per surface when no record names them: run 41347058507's
# (docs/lanes/ci-speed-7.md, 4,843 in all).
# #514: the number surface's is its listing (`SET_MUTANTS`), no run having measured it.
COMPLETE_RUN_MUTANTS = {"script": 2059, "beef": 748, "merkle": 101, "wire": 793,
                        "substrates": 1142, "identity": 234, "numbers": 230}
# The hosted runner's limit, 360 minutes (the mutants job's `timeout-minutes` is
# JOB_TIMEOUT_MINUTES, 345, since #705's six-hour finding).
JOB_MINUTES = 360
NIGHT_SHARD_MINUTES = 45
# The heavy-run cap by window (#791, the owner's word of 2026-11-04 17:1xZ through
# the keeper, amending the balance rule of 2026-10-26 and the fleet's cap of 10:0xZ
# 2026-11-03, six of the twenty in every hour until then): a heavy hosted run (a
# complete mutation run, a nightly) takes up to WINDOW_PARALLEL of the account's
# slots inside its own window when no other heavy run of the account is
# scheduled in that window, SHARED_PARALLEL otherwise. The word names a nightly a
# heavy run, so the incremental night takes the same rule (its six of the balance
# rule, NIGHT_PARALLEL until #791, is gone). The one place the figure lives (GitHub
# reads no `env` in `strategy`; the mutants and fuzz matrices read the plan's
# `max_parallel` output); its owner is loop four's #675, which reads the account's
# occupancy from the API and moves it.
# The account has sixty hosted slots since 2026-12-02 (twenty until then, the figures
# 14, 6 and 20). Decided that day: a heavy run takes at most forty, ACCOUNT_SLOTS less
# RESERVED_SLOTS, and always leaves twenty for the pull requests of every repository of
# the account: forty inside this crate's window, twenty inside another repository's
# window and by day, the dispatch input's bound 1 to 40. tests/arch_nightly_cap.rs
# refuses the window's figure above 40, the shared one above 20, the input's bound above
# 40, and a window's figure or an input's bound that leaves fewer than twenty of the sixty.
ACCOUNT_SLOTS = 60
RESERVED_SLOTS = 20
WINDOW_PARALLEL = 40
SHARED_PARALLEL = 20
# The dispatch's `heavy_max_parallel` input overrides the window for one run, inside
# the forty a heavy run may take of the account's sixty slots.
PARALLEL_BOUNDS = (1, 40)
# The keeper's windows table (#791): one row per window, its UTC hours [start, end),
# its owner, whether it is this crate's, and the keeper's source. A later word edits a
# row, not the code. A window past midnight wraps (start > end). A row without hours
# matches no dispatch.
HEAVY_WINDOWS = (
    {"start": 1, "end": 9, "ours": True,
     "owner": "bsv-rs: the complete run's 01:00Z slot, the incremental night's 07:00Z and the pin-chain dispatches",
     "source": "#791, the owner's word of 2026-11-04 17:1xZ through the keeper"},
    {"start": 17, "end": 20, "ours": False,
     "owner": "bsv-wallet-cli: its night",
     "source": "#791, the keeper's table of 2026-11-04 18:0xZ (it supersedes the one-hour entries of 2026-11-03)"},
    {"start": 20, "end": 1, "ours": False,
     "owner": "wallet-toolbox: its night",
     "source": "#791, the keeper's table of 2026-11-04 18:0xZ (it supersedes the one-hour entries of 2026-11-03)"},
)
# The day, 09:00Z to 17:00Z, is every repository's pull requests: outside every window, a
# heavy run at SHARED_PARALLEL (twenty of the sixty since 2026-12-02; six of twenty until then).


def window_text(row):
    return f"{row['owner']}, {row['start']:02d}:00Z to {row['end']:02d}:00Z"


def windows_at(at):
    """The rows of HEAVY_WINDOWS holding `at`'s hour: [start, end), a window past
    midnight wrapping, a row without hours holding none."""
    hour = at.hour
    def holds(row):
        if row["start"] is None:
            return False
        if row["start"] < row["end"]:
            return row["start"] <= hour < row["end"]
        return hour >= row["start"] or hour < row["end"]
    return [row for row in HEAVY_WINDOWS if holds(row)]


def own_window(at):
    """This crate's window row when `at` is inside it and inside no other run's, else None."""
    here = windows_at(at)
    if any(not row["ours"] for row in here):
        return None
    return next((row for row in here if row["ours"]), None)


def heavy_max_parallel(at, override=None):
    """The heavy run's slots at `at` (a UTC datetime) and why (#791).

    The dispatch's input, when given, over the window, bounded to PARALLEL_BOUNDS;
    else WINDOW_PARALLEL inside this crate's window with no other heavy run's
    window at the hour, SHARED_PARALLEL otherwise. The figure of the run's opening
    waves: `split_tail` moves the waves projected past the window's end to SHARED_PARALLEL.
    """
    if override is not None and str(override).strip() != "":
        text = str(override).strip()
        low, high = PARALLEL_BOUNDS
        if not re.fullmatch(r"[0-9]+", text) or not low <= int(text) <= high:
            raise SystemExit(f"heavy_max_parallel: `{text}` is not an integer from "
                             f"{low} to {high} (a heavy run's share of the account's "
                             f"{ACCOUNT_SLOTS} slots, {RESERVED_SLOTS} left to pull requests)")
        return int(text), f"the dispatch input heavy_max_parallel={int(text)}"
    clock = at.strftime("%H:%MZ")
    here = windows_at(at)
    others = [row for row in here if not row["ours"]]
    if others:
        return SHARED_PARALLEL, (f"at {clock}, inside another heavy run's window ("
                                 f"{'; '.join(window_text(r) for r in others)})")
    if here:
        return WINDOW_PARALLEL, f"at {clock}, inside this crate's window ({window_text(here[0])})"
    return SHARED_PARALLEL, f"at {clock}, outside every window"
RECORD_ARTIFACT = "mutation-record"


# The tail (#791, the keeper's word of 2026-11-04 18:0xZ): "a run overrunning its
# window drops to six for the waves after the window's end: the plan's shard estimates
# project each wave's end at dispatch, the waves projected inside 01:00Z to 09:00Z run
# at fourteen and those past it at six [...] never fourteen into the CLI's window." (The
# figures of the account's twenty slots; forty and twenty of its sixty since 2026-12-02.)
# The waves are the matrix's order cut into runs of the window's figure, each starting
# when the previous one's longest shard ends; a shard's minutes are the last complete
# record's `job_minutes` in the tree (a shard's minutes do not move with the figure,
# only the waves do), a shard the record does not name its surface's longest there.
# An incremental night's shards are not the complete run's (other files, other
# counts): their minutes are the plan's own estimates, the keeper's "the plan's shard
# estimates" (NIGHT_SHARD_MINUTES a shard at most, by the night's sizing).
RECORDS_GLOB = "docs/census/mutants-*.json"


def recorded_shard_minutes(repo=Path(".")):
    """The newest record in the tree with shards: its path and {(surface, shard): minutes}."""
    for path in sorted((Path(repo) / "docs/census").glob("mutants-*.json"), reverse=True):
        shards = json.loads(path.read_text()).get("shards") or []
        if shards:
            return (path.relative_to(repo).as_posix(),
                    {(row["surface"], row["shard"]): row["job_minutes"] for row in shards})
    return None, {}


def shard_estimate(row, minutes):
    """A matrix row's minutes: the record's, else its surface's longest there, else the
    record's longest, else the plan's own estimate (no record in the tree)."""
    if (row["surface"], row["shard"]) in minutes:
        return minutes[(row["surface"], row["shard"])]
    surface = [m for (s, _), m in minutes.items() if s == row["surface"]]
    if surface or minutes:
        return max(surface or minutes.values())
    return row.get("estimated_minutes", 0)


def window_end(row, at):
    """The end of the window `row` holding `at`, a datetime."""
    end = at.replace(hour=row["end"], minute=0, second=0, microsecond=0)
    return end if end > at else end + timedelta(days=1)


def project_waves(matrix, minutes, at, figure):
    """Each wave of `figure` shards in matrix order and its projected end."""
    waves, clock = [], at
    for start in range(0, len(matrix), figure):
        wave = matrix[start:start + figure]
        clock = clock + timedelta(minutes=max(shard_estimate(r, minutes) for r in wave))
        waves.append((wave, clock))
    return waves


def split_tail(matrix, at, figure, reason, override=None, recorded=(None, {})):
    """The window's shards at `figure`, the tail at SHARED_PARALLEL, and the reason (#791).

    Outside this crate's window, or the matrix empty: no tail, the figure as given.
    Inside it, the waves projected to end at or before the window's end run at the
    figure (the window's, or the dispatch input's) and the rest are the tail at the
    shared figure; a run whose opening wave already ends past the window runs whole at
    the shared figure, or at its own when that is lower (a run never takes more slots
    than its window or its input gave it).
    """
    row = own_window(at)
    if row is None or not matrix:
        return list(matrix), [], figure, reason
    source, minutes = recorded
    end = window_end(row, at)
    waves = project_waves(matrix, minutes, at, figure)
    def clock(when):
        return when.strftime("%H:%MZ") + ("" if when.date() == at.date() else " the next day")
    window = [r for wave, ends in waves if ends <= end for r in wave]
    tail = [r for wave, ends in waves if ends > end for r in wave]
    ends = ", ".join(clock(e) for _, e in waves)
    by = f"by {end.strftime('%H:%MZ')}"
    told = (f"{reason}; the waves of {figure} projected from "
            f"{source or 'the plan estimates'} end at {ends}")
    shared = min(figure, SHARED_PARALLEL)
    if override is not None and str(override).strip() != "":
        told += f" (the input sets the window's waves; the tail stays {shared})"
    if not window:
        return list(matrix), [], shared, (
            f"{told}: the opening wave ends past the window, every one of the "
            f"{len(matrix)} shards at {shared}")
    if not tail:
        return window, [], figure, f"{told}: every wave ends {by}, all {len(window)} shards at {figure}"
    return window, tail, figure, (
        f"{told}: the {len(window)} shards of the waves ending {by} at {figure}, "
        f"the {len(tail)} after them the tail at {shared}")
# A change to these reaches every measured file, whatever it touches.
EVERYTHING = {
    "Cargo.toml": "the manifest: a dependency, a feature or a profile reaches every file that uses it",
    "Cargo.lock": "the resolved graph: a dependency bump reaches every file that uses it",
    "build.rs": "the build script runs before every test binary",
    "src/lib.rs": "the crate root: every module, and the unit-test skips are read from it",
    "src/error.rs": "the one Error every module returns and every test compares",
    ".github/workflows/nightly.yml": "the oracle's jobs, toolchain, corpus pin, timeouts and memory ceiling",
    ".github/scripts/nightly_mutants.py": "the selection, the skips and the score",
    ".github/scripts/affected_tests.py": "the reach rule's reading of the targets that test a file (#685)",
    ".github/scripts/mutants_entries.py": "the assembly of the one configuration the tool is given: every file's exclusions",
    ".github/scripts/test-runner-memory-ceiling.sh": "the ceiling decides a runaway mutant's outcome",
}


def is_doc(path):
    return path.startswith("docs/") or path.endswith(".md")


TEST_ONLY_NAME = re.compile(r"(?:^|_)tests\.rs$")


def is_test_only(path, root=Path(".")):
    """A unit-test module: `#![cfg(test)]` before its first item, or named `tests.rs`/`*_tests.rs`.

    cargo-mutants generates no mutant in a `#[cfg(test)]` module (#666 fold, F2):
    such a file is a test of its surface, never a measured file.
    """
    if TEST_ONLY_NAME.search(Path(path).name):
        return True
    source = root / path
    if not source.exists():
        return False
    for line in source.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        return line.replace(" ", "") == "#![cfg(test)]"
    return False


def measured_files(root=Path(".")):
    """Every file a complete run mutates and scores, with its surface; test-only files are not."""
    return {str(p.relative_to(root)): surface for surface, patterns in SURFACES.items()
            for pattern in patterns for p in sorted(root.glob(pattern))
            if in_surface(str(p.relative_to(root)), surface)
            and not is_test_only(str(p.relative_to(root)), root)}


def probe_files(root=Path(".")):
    """Every file a probe of a diff can measure, with its surface (#1187): the measured files,
    and every other `.rs` under `src/` outside the surfaces' homes that is no test-only module,
    in the probe's own `rest`."""
    found = measured_files(root)
    homes = [h for paths in SURFACE_HOMES.values() for h in paths]
    for p in sorted((root / "src").rglob("*.rs")):
        path = str(p.relative_to(root))
        if (path not in found and not any(path.startswith(h) for h in homes)
                and not is_test_only(path, root)):
            found[path] = PROBE_REST
    return found


def no_test_set(files, sets):
    """The probe's refusal (#1187): each `rest` file of `files` whose whole set holds no
    binary. A file whose stage one alone is empty is no refusal: it runs `--lib`, and its
    survivors its set in stage two, as a surface's file does."""
    unreached = [f for f in sorted(files) if not sets.get(f)]
    if unreached:
        raise SystemExit("a probe measures no file against --lib alone (#1187): "
                         + "; ".join(f"{f}: no test in its set (no binary names its module, "
                                     f"its row or one of its items, nor, for a crate-private "
                                     f"module, one calling it)" for f in unreached))


def tested_by(path, measured, root=Path(".")):
    """The measured files a test-only source tests (#666 fold, F1 and F2): its directory's
    measured files and the module whose `mod` line (or `#[path]`) declares it."""
    source = Path(path)
    parents = {source.parent / "mod.rs", source.parent.with_suffix(".rs")}
    declared = re.compile(rf"#\[path\s*=\s*\"{re.escape(source.name)}\"\]"
                          rf"|\bmod {re.escape(source.stem)}\s*;")
    for sibling in sorted((root / source.parent).glob("*.rs")) if (root / source.parent).is_dir() else ():
        if declared.search(sibling.read_text(errors="replace")):
            parents.add(sibling.relative_to(root))
    return {f for f in measured if Path(f).parent == source.parent or Path(f) in parents}


def cell_spans(row):
    """The `(start, end)` of each cell of a Markdown table row, the outer pipes dropped: a
    cell boundary is a `|` outside a code span and not escaped. A code span opens at a run of
    n backticks and closes at the next run of exactly n (CommonMark 6.1); a run with no closer
    is text. A backslash escapes the next character outside a code span (`\\|` text, `\\\\|`
    a backslash and a boundary) and is text inside one. Until the rows lane every unescaped
    `|` was a boundary, so a `||` inside backticks was read as two more cells and written
    back as `` ` |  | ` `` (the fix-817 lane's finding, 2026-11-12)."""
    bars, i, n = [], 0, len(row)
    while i < n:
        c = row[i]
        if c == "\\":
            i += 2
            continue
        if c == "`":
            j = i
            while j < n and row[j] == "`":
                j += 1
            k = j
            while k < n:
                if row[k] != "`":
                    k += 1
                    continue
                m = k
                while m < n and row[m] == "`":
                    m += 1
                if m - k == j - i:
                    break
                k = m
            i = m if k < n else j
            continue
        if c == "|":
            bars.append(i)
        i += 1
    return [(a + 1, b) for a, b in zip(bars, bars[1:])]


def row_cells(row):
    """A table row's cells, stripped, the outer pipes dropped (`cell_spans`)."""
    return [row[a:b].strip() for a, b in cell_spans(row)]


def row_names(line):
    """A row's File cell's files as `(name, stem)`, the stem the key every reader of the rows
    uses (#712)."""
    names = re.findall(r"`([^`]+)\.rs`", (row_cells(line) or [""])[0])
    return [(f"{name}.rs", Path(name).stem) for name in names]


def table_rows(text):
    """The `## Files` rows of a text holding them as a table (`tests/CLAUDE.md` until the rows
    moved to `tests/rows/`, and `base_rows_text` of any commit): each row's line number, its
    text and its File cell's files (`row_names`)."""
    inside = False
    for number, line in enumerate(text.splitlines(), 1):
        if line.startswith("## "):
            inside = line.strip() == "## Files"
        elif inside and line.startswith("| `"):
            yield number, line, row_names(line)


# The tests' guide, one row a file: `tests/rows/<stem>.md` holds one line, the row.
ROWS_DIR = "tests/rows"


def is_rows_path(path):
    """A changed path that can move a row: a row file, or `tests/CLAUDE.md`, which held the
    rows until they moved (a base older than the move still holds them there)."""
    return path == "tests/CLAUDE.md" or path.startswith(f"{ROWS_DIR}/")


def folder_rows(root=Path(".")):
    """`tests/rows/`'s rows in file-name order: each row file's path, its row (the file's
    opening line) and the row's files (`row_names`). The folder's form (one line a file, the
    file named by the row's stem) is `rows_from_sources.check`'s to refuse."""
    folder = root / ROWS_DIR
    for path in sorted(p for p in folder.glob("*.md") if p.is_file()):
        line = (path.read_bytes().decode("utf-8").splitlines() or [""])[0]
        yield f"{ROWS_DIR}/{path.name}", line, row_names(line)


def test_rows(root=Path("."), text=None):
    """Each test file's stem to the text of its row: the rows of `tests/rows/`, or of `text`
    (a table, `table_rows`) when one is given."""
    if text is None:
        return {stem: line for _, line, files in folder_rows(root) for _, stem in files}
    return {stem: line for _, line, files in table_rows(text) for _, stem in files}


def base_rows_text(repo, commit):
    """The rows of `commit` as one text `table_rows` reads: `tests/CLAUDE.md` as it stood (a
    commit older than the move holds the table there) and after it every line of
    `tests/rows/` under a `## Files` heading of its own. Empty when the commit has neither.
    The folder is read by git's plumbing (`ls-tree -z`, then `cat-file --batch`), whose
    output no configuration of a host changes (a `grep.lineNumber`, a `grep.patternType`
    or a colour setting would rewrite or drop the lines a `git grep` prints)."""
    old = subprocess.run(["git", "show", f"{commit}:tests/CLAUDE.md"], cwd=repo, text=True,
                         capture_output=True, check=False)
    text = old.stdout if old.returncode == 0 else ""
    listed = subprocess.run(["git", "ls-tree", "-r", "-z", "--name-only", commit, "--",
                             f"{ROWS_DIR}/"], cwd=repo, capture_output=True, check=False)
    paths = sorted(p for p in listed.stdout.split(b"\0") if p) if listed.returncode == 0 else []
    if not paths:
        return text
    asked = b"".join(commit.encode() + b":" + path + b"\n" for path in paths)
    blobs = subprocess.run(["git", "cat-file", "--batch"], cwd=repo, input=asked,
                           capture_output=True, check=True).stdout
    lines, at = [], 0
    for _ in paths:
        end = blobs.index(b"\n", at)
        size = int(blobs[at:end].split()[2])
        lines.append(blobs[end + 1:end + 1 + size].decode("utf-8"))
        at = end + 1 + size + 1
    return text + "\n## Files\n\n" + "".join(
        line if line.endswith("\n") else line + "\n" for line in lines)


def row_reach(row, measured, root=Path(".")):
    """The measured files a row names (a test-only file by the files it tests),
    else every measured file of a module it names."""
    paths = {f"src/{path}" for path in re.findall(
        r"(?<![\w.-])(?:src/)?((?:[a-z0-9_]+/)+[a-z0-9_]+\.rs)", row)}
    named = paths & set(measured)
    for path in paths - set(measured):
        if is_test_only(path, root):
            named |= tested_by(path, measured, root)
    if named:
        return named
    modules = set(re.findall(r"src/([a-z_]+)/", row)) | set(
        re.findall(r"`(?:crate::|bsv_rs::|bsv::)?([a-z_]+)::", row))
    return {file for file in measured if file.split("/")[1] in modules}


MUTANTS_SETTINGS = ".cargo/mutants.toml"
MUTANTS_ENTRIES = ".cargo/mutants.d/"


def mutants_exclusions(text):
    """The assembled configuration's exclude_re entries and every other key, apart."""
    config = tomllib.loads(text) if text else {}
    excluded = set(config.pop("exclude_re", []))
    return excluded, config


def excluded_file(pattern):
    """The file an anchored exclusion names (`^src/script/script\\.rs:257:30: ...`)."""
    match = re.match(r"\^((?:[a-z0-9_]+/)+[a-z0-9_]+)\\\.rs:", pattern)
    return f"{match.group(1)}.rs" if match else None


# The callee rule (#666 fold, hole 3; the keeper's letter, the second fold): a
# changed source under `src/<m>/`, measured or not (never a test-only one),
# reaches, one level deep, every measured file whose text names the module by a
# `crate::<m>` path (a `use crate::<m>::` line, a `crate::<m>::` path, or `<m>::`
# inside a `use crate::{...}` group). A callee two levels down (a change in
# `primitives` that only `transaction` reads, read by a measured file) is not
# followed: the complete run catches it. Off, a changed measured file reaches
# itself and a module's other source its own measured files alone (cut 7's
# rule). The plan counts the files it added per night (`callee_added`).
CALLEE_RULE = True


def callers(module, measured, text):
    """The measured files whose `crate::` paths name `module` (the one-level graph)."""
    direct = re.compile(rf"\bcrate::{re.escape(module)}\b")
    group = re.compile(rf"\bcrate::\{{[^;]*?\b{re.escape(module)}\b", re.DOTALL)
    return {f for f in measured if direct.search(text(f)) or group.search(text(f))}


def reach(changed, root=Path("."), base_mutants="", head_mutants=None, base_rows=None,
          callee=None, base_text=None):
    """The reach rule: each changed path to the measured files it re-measures.

    Returns (everything, reasons, files): `everything` names the path that reaches
    every file, `reasons` maps each changed path to what it reaches and why.
    `callee` switches the callee rule (`CALLEE_RULE` when None). `base_text` reads a
    path at the complete run's commit (None when absent there): a test's base reading
    decides which files' selections held it (#685).
    """
    import affected_tests  # here, not at the top: it imports this module
    if callee is None:
        callee = CALLEE_RULE
    measured = measured_files(root)
    rows = test_rows(root)
    asked = {}
    tree = affected_tests.Tree(root)
    texts = {}

    def selecting(uses):
        """The measured files whose selection runs a binary naming `uses`' modules (#685: a
        file's selection is the binaries naming its own module, the direct reading)."""
        return {f for f in measured if f.split("/")[1] in uses}

    def base_uses(stem, row_table):
        """A binary's modules as the base read them: its text's paths and its base row's."""
        body = base_text(f"tests/{stem}.rs") if base_text else None
        return (affected_tests.used_modules(body or "", tree.modules, tree.exported)
                | affected_tests.row_modules(row_table.get(stem, ""), tree.modules, stem))

    def text(path):
        path = root / path
        if path not in texts:
            texts[path] = path.read_text(errors="replace")
        return texts[path]

    def declares(source, path):
        """True when `source` compiles the `.rs` file `path` in: a `#[path]` or an
        `include!` string that resolves to it, or the `mod` line of its parent module."""
        target, here = Path(path), Path(source).parent
        for literal in re.findall(r'"([^"\n]+\.rs)"', text(source)):
            if Path(os.path.normpath(here / literal)) == target:
                return True
        stem, home = ((target.parent.name, target.parent.parent) if target.name == "mod.rs"
                      else (target.stem, target.parent))
        parent = Path(source)
        if parent == home / "mod.rs" or parent == home.with_suffix(".rs"):
            return re.search(rf"^\s*(?:pub(?:\([^)]*\))? )?mod {re.escape(stem)}\s*;",
                             text(source), re.MULTILINE) is not None
        return False

    def mentions(source, path):
        """True when `source`'s text names the data file `path` (#666 fold, F3): its name
        whole, or its directory's path when that is two or more deep under `tests/`
        (`fixtures/wire/`, read through a `format!`-built path)."""
        body, target = text(source), Path(path)
        if re.search(rf"(?<![\w.-]){re.escape(target.name)}", body):
            return True
        directory = target.parent.relative_to("tests")
        return len(directory.parts) >= 2 and f"{directory.as_posix()}/" in body

    def namers(path):
        """The compiled sources that name a file under `tests/`: a module by its
        declaration, a data file by its name or its directory."""
        hit = declares if path.endswith(".rs") else mentions
        sources = [*sorted((root / "tests").rglob("*.rs")), *sorted((root / "src").rglob("*.rs"))]
        return [str(p.relative_to(root)) for p in sources
                if str(p.relative_to(root)) != path and hit(str(p.relative_to(root)), path)]

    def reach_test(path):
        stem = Path(path).stem
        base_table = test_rows(root, base_rows) if base_rows is not None else {}
        riding = {f for f, s in measured.items() if stem in SURFACE_TESTS.get(s, ())}
        if riding:
            # #603: a binary a surface runs beside its selection meets every mutant of it.
            return riding, "a binary its surface runs beside the selection (#603)"
        if stem in affected_tests.APART or stem in COST_CHECKS:
            return set(), "a binary run apart or a cost check: no selection runs it"
        if (root / path).exists():
            # #685: the files whose selection runs it now, or ran it at the base.
            scope, row_table, removed = selecting(tree.uses.get(stem, set())), rows, ""
            if base_text:
                scope |= selecting(base_uses(stem, base_table))
        else:
            # #666 fold, hole 1: a deleted test is judged by the base's selection
            # and its base row: the mutants it killed are measured again.
            scope, row_table = selecting(base_uses(stem, base_table)), base_table
            removed = "removed; by the base's selection and row: "
        if not scope:
            return set(), "a test no file's selection runs: it never meets a mutant"
        surfaces = "/".join(s for s in SURFACES if any(measured[f] == s for f in scope))
        named = (row_reach(row_table[stem], measured, root) & scope
                 if stem in row_table else set())
        if named:
            return named, f"{removed}its row ({ROWS_DIR}/), within the {surfaces} selection"
        return scope, (f"{removed}in the {surfaces} selection; its row names "
                       f"no measured file or module")

    def reach_rows():
        """#685: a changed row moves the files whose selection its modules decide. Read once
        a call of `reach`: every changed row file asks it, and the answer is the rows'."""
        if "rows" in asked:
            return asked["rows"]
        base_table = test_rows(root, base_rows) if base_rows is not None else rows
        found = set()
        for stem in affected_tests.changed_rows(base_table, rows):
            if stem in affected_tests.APART or stem in COST_CHECKS:
                continue
            own = affected_tests.used_modules(tree.texts.get(stem, ""), tree.modules, tree.exported)
            found |= (selecting(own | affected_tests.row_modules(rows.get(stem, ""), tree.modules, stem))
                      ^ selecting(own | affected_tests.row_modules(base_table.get(stem, ""),
                                                                   tree.modules, stem)))
        asked["rows"] = (found, "the rows whose modules changed: the files whose selection "
                                "they decide")
        return asked["rows"]

    def reach_one(path, seen):
        if path in seen:
            return set(), "already reached"
        seen.add(path)
        if path in EVERYTHING:
            return None, EVERYTHING[path]
        if is_rows_path(path):
            return reach_rows()
        if is_doc(path):
            return set(), "documentation: never compiled"
        if path == MUTANTS_SETTINGS or path.startswith(MUTANTS_ENTRIES):
            # The settings file or one source's entries file: both sides are read assembled
            # (`mutants_entries.assembled`), so the move of the entries into the folder, and
            # of an entry between the two forms, reaches nothing by itself.
            base_ex, base_rest = mutants_exclusions(base_mutants)
            head_ex, head_rest = mutants_exclusions(
                mutants_entries.assembled_text(root / MUTANTS_SETTINGS)
                if head_mutants is None else head_mutants)
            if base_rest != head_rest:
                return None, "a cargo-mutants setting other than exclude_re: every file's mutants"
            files = {excluded_file(p) for p in base_ex ^ head_ex}
            if None in files:
                return None, "an exclusion that names no file: it may match any mutant"
            return files & set(measured), "the exclusions added or removed name these files"
        if path.startswith(".cargo/"):
            return None, "cargo's configuration: every build"
        if path.startswith("src/"):
            parts = path.split("/")
            if len(parts) == 2:
                return None, "a crate-root source: every module's"
            if path.endswith(".rs") and is_test_only(path, root):
                return (tested_by(path, measured, root),
                        "a test-only module: the files it tests (its directory's and its parent's)")
            if path in measured:
                files, why = {path}, "a measured file"
            else:
                files = {f for f in measured if f.split("/")[1] == parts[1]}
                why = f"a source of src/{parts[1]}/: its module's measured files"
            if callee:
                calling = callers(parts[1], measured, text) - files
                if calling:
                    return files | calling, (
                        f"{why} and, one level, the {len(calling)} whose "
                        f"crate::{parts[1]} paths call it")
            return files, why
        if path in measured:
            return {path}, "a measured file"
        if path.startswith("tests/"):
            if path.count("/") == 1 and path.endswith(".rs"):
                return reach_test(path)
            if not (root / path).exists():
                return set(), "removed: what named it changed with it"
            found, via = set(), namers(path)
            for source in via:
                files, _ = reach_one(source, seen)
                if files is None:
                    return None, f"named by {source}, which reaches every file"
                found |= files
            if not via:
                return set(), "no compiled test or source names it (a recorder, a vector no test reads)"
            return found, "through the sources that name it: " + ", ".join(via)
        return set(), "outside the library and its tests: no selection compiles it"

    reasons, files = {}, set()
    for path in sorted(changed):
        reached, why = reach_one(path, set())
        if reached is None:
            reasons[path] = {"files": "everything", "why": why}
            return path, reasons, set(measured)
        reasons[path] = {"files": sorted(reached), "why": why}
        files |= reached
    return None, reasons, files


def minutes_per_mutant(surface, targets):
    """A mutant's estimated minutes when its shard runs `targets` integration binaries (#685):
    the rate measured at the selection of its run, and each target more or fewer at the
    measured cost of one."""
    extra = targets - SELECTION_AT_RATES[surface]
    return max(MINUTES_PER_MUTANT[surface] + extra * MINUTES_PER_TARGET, MINUTES_PER_MUTANT[surface] / 2)


def two_part_minutes_per_mutant(surface, targets):
    """A mutant's estimated minutes read in two parts (#703's second fold): the rate at its
    run's selection, each target more rebuilt by every mutant and run by each survivor."""
    extra = targets - SELECTION_AT_RATES[surface]
    seconds = REBUILD_SECONDS_PER_TARGET + SURVIVOR_SHARE[surface] * SURVIVOR_SECONDS_PER_TARGET
    return MINUTES_PER_MUTANT[surface] + extra * seconds / 60


def complete_split(targets):
    """The complete run's shards over a reading's sets: SLOT_LIMIT shared out by the
    slope's estimate (floors, one shard at least, the largest remainders), then each
    surface raised until no shard's two-part estimate passes SHARD_CEILING_MINUTES."""
    minutes = {s: COMPLETE_RUN_MUTANTS[s] * minutes_per_mutant(s, targets[s]) for s in SURFACES}
    share = {s: minutes[s] * SLOT_LIMIT / sum(minutes.values()) for s in SURFACES}
    count = {s: max(1, math.floor(share[s])) for s in SURFACES}
    by_remainder = sorted(SURFACES, key=lambda s: share[s] - math.floor(share[s]), reverse=True)
    for surface in by_remainder[:max(0, SLOT_LIMIT - sum(count.values()))]:
        count[surface] += 1
    return {s: max(count[s], math.ceil(COMPLETE_RUN_MUTANTS[s]
                                       * two_part_minutes_per_mutant(s, targets[s])
                                       / SHARD_CEILING_MINUTES)) for s in SURFACES}


def complete_shards(targets, minutes=None):
    """A complete run's shards over each surface's set as it stands: COMPLETE_SHARDS at
    least (the method's reading at ESTIMATE_TARGETS), each surface raised until neither its
    slope estimate (`minutes`, its estimated shard-minutes, a complete run's mutants at its
    set's slope when not given, over the count) nor its two-part estimate (the same
    minutes read at the two-part rate) passes SHARD_CEILING_MINUTES. Each surface's count reads its own set alone, so a run of one
    surface takes the whole run's count; a test binary added to a set raises its count by
    itself where the estimate needs it, and no shard nears JOB_MINUTES."""
    minutes = minutes or {}
    counts = {}
    for surface, count in targets.items():
        slope = minutes.get(surface, COMPLETE_RUN_MUTANTS[surface]
                            * minutes_per_mutant(surface, count))
        two_part = slope * two_part_minutes_per_mutant(surface, count) / minutes_per_mutant(surface, count)
        counts[surface] = max(COMPLETE_SHARDS[surface],
                              math.ceil(slope / SHARD_CEILING_MINUTES),
                              math.ceil(two_part / SHARD_CEILING_MINUTES))
    return counts


# A complete run's shards counted from measured minutes (#705's six-hour finding,
# run 46809018009 of 2026-12-02 on `beta` e83693d1): the plan above gave the script
# surface nine shards from a one-pass rate, and under the two stages of #705 four of
# the nine ran into the hosted runner's six hours and were cancelled, one more ended at
# 5 h 59 min. Since then each surface's count is derived from the newest measurement of
# its shards in the tree: the longest shard of a complete run is expected to end inside
# SHARD_BOUND_MINUTES, two thirds of the runner's limit, the third left for a slower
# runner (one of that run's runners took 1.8 times another's minutes on the same work)
# and for a surface that grew since its measurement. The measurement is a complete
# run's record (`docs/census/mutants-*.json`, its `shards`) or, for a run that did not
# complete, the shard minutes read from its artifacts by `timing`
# (`docs/census/shard-minutes-*.json`); the newest of either kind wins, per surface.
RUNNER_LIMIT_MINUTES = 360
SHARD_BOUND_MINUTES = RUNNER_LIMIT_MINUTES * 2 // 3
# #705: each surface's mutants as cargo-mutants 27.1.0 lists them over its set on the tree
# (`cargo mutants --list --features <the surface's> --file <its globs>`, nothing built;
# at d9252a55 with the set of #705's split files; recounted at v0.9.0, 2183a04e, where
# five files had joined the sets: `spend/conditional.rs` 29 mutants,
# `beef/parse_budget.rs` 54, `beef_stream/bump_root.rs` 21, `beef_stream/content.rs` 24,
# `identity/display_validation.rs` 55; the figures until then 2,556, 1,449, 175, 747,
# 1,162 and 981; listed again at #1187's split of the wire codec, where
# `wire/writer.rs` joined the wire set with 88 of `wire/encoding.rs`'s 187, the set's
# 746 unmoved). A surface's count reads the larger of
# this and its measurement's mutants, so a set that grew since its measurement (the BEEF
# surface from 765 to 1,449, the Merkle from 87 to 175, identity from 235 to 981 when the
# split files came in) takes the shards its listing needs, not its last run's. Recounted
# when a set moves; a surface that grows past it without a recount is covered by the
# third of the runner's limit SHARD_BOUND_MINUTES leaves.
# #514: the script set is listed under its own word with `num_int.rs` left to the number
# surface (`SURFACE_EXCLUDES`), and the number surface's set (the number type's two files
# and the interpreter's arm over it) is listed under its word; listed again when
# `BigNumber`'s engine on the number type joined it, and again when the engine's own
# representation (`number/large.rs` and its three parts under `number/large/`) joined it,
# and again when its multiply below the transform (`number/large/mul.rs`) joined it,
# and again when its two transforms (the design's steps L3 and L4) joined it,
# and again when its divide below Newton's threshold (step L5) joined it,
# and again when the divide's top rung, `number/large/div/newton.rs` (the rest of step L5),
# joined it,
# and again when its readers of text (step L7, `number/large/text.rs`) joined it: the
# listing's 59 more over the same files added to the figure, and again when the script
# number's byte doors joined the engine (`bignum_engine_int.rs`'s three, one body each in
# `script_num.rs`, so the probe judges each arm under its own word): 4 more. The BEEF set
# listed again when the index's held counts (`beef_stream/held.rs`, #91) joined it: 32 more;
# and again when the readers' element memory bound (`beef_stream/memory_budget.rs`, #91)
# joined it: 69 more. The script set's again when the run over lent scripts and its owner
# (`spend/owner.rs`, #91) joined it: 46 more.
SET_MUTANTS = {"script": 2606, "beef": 1612, "merkle": 222, "wire": 746,
               "substrates": 1153, "identity": 995, "numbers": 1972}
# A shard never runs to the runner's limit: the job's own bound is under it, and the run
# step stops its shard at SHARD_DEADLINE_MINUTES from the step's start and writes the
# partial record the judge reads as incomplete by time (`run`, `collect`), leaving the
# rest for the setup before it (about 4 minutes measured) and the package and upload
# after it. The workflow's `timeout-minutes` and `--deadline-minutes` are these literals
# (tests/arch_nightly_cap.rs pins the two jobs' steps alike; the scripts' tests pin the
# figures to these constants).
JOB_TIMEOUT_MINUTES = 345
SHARD_DEADLINE_MINUTES = 315
# `run`'s exit code for a shard stopped at its deadline (`timeout`'s own code).
INCOMPLETE_BY_TIME = 124
TIMINGS_GLOB = "shard-minutes-*.json"
# A mutant that times out is not allowed to eat a shard (run 46886154726 of 2026-12-02 on
# `beta` 6d0e5577: BEEF shard 5/6 ended its two stages at 299 minutes and reached its
# deadline inside the lone re-run of one stage-one timeout, so 241 judged mutants read
# as an incomplete shard and the surface's every file as PARTIAL). One mutant's cost is
# bounded by the limits it is judged under, which do not move: its pass's limit (the
# surface's minimum or TEST_TIMEOUT_MULTIPLIER baselines of its pass, whichever is
# more), then in its lone re-run the whole set's baseline re-timed and the same limit
# over it, 1 + TEST_TIMEOUT_MULTIPLIER whole-set baselines (measured on BEEF 4/6: 6.6
# minutes of baseline and 14.5 of the mutant, 21.1). What moves is the plan: every
# shard's bound holds RERUN_RESERVE such re-runs at its surface's slowest measured
# whole-set baseline (`surface_measure`'s `rerun`), beside its fixed minutes read
# without the re-runs it happened to meet, so a timeout spends minutes the plan counted,
# and the 75 minutes between SHARD_BOUND_MINUTES and SHARD_DEADLINE_MINUTES stay the
# slower runner's. Two is the most any of that run's 57 shards met (17 timeouts in a pass),
# and the floor: a surface whose measured shards met more holds the most one of them ended
# (`surface_measure`'s `reruns`; the numbers surface's run 49339916726 of 2026-12-14, where
# a shard ended six and two shards planned for two reached their deadline in their re-runs).
# No limit a mutant is judged under is lowered: a lower one would read a slow survivor
# as a timeout row, outside the score's denominator, which is how a survivor hides.
RERUN_RESERVE = 2


def record_timing_rows(record):
    """A complete run's record's shards as measured rows: each shard's mutants, its
    mutants' minutes (its passes' minutes less their baselines) and its fixed minutes (the
    job's wall less its mutants' minutes: the setup, the baselines, the lone re-runs)."""
    rows = []
    for shard in record.get("shards") or []:
        baseline = shard.get("minutes_by_outcome", {}).get("baseline", 0.0)
        mutant_minutes = shard["mutants_minutes"] - baseline
        rows.append({"surface": shard["surface"], "shard": shard["shard"],
                     "ended": "complete", "mutants": shard["total_mutants"],
                     "mutant_minutes": round(mutant_minutes, 1),
                     "fixed_minutes": round(shard["job_minutes"] - mutant_minutes, 1),
                     "stages": CONFIRMATION_STAGES if shard.get("confirmation") == "two stages"
                     else 1})
    return rows


def measured_sources(repo=Path(".")):
    """Every measurement of shards in the tree, newest first by its date: `(path, rows)`."""
    census = Path(repo) / "docs/census"
    found = []
    for path in census.glob("mutants-*.json"):
        rows = record_timing_rows(json.loads(path.read_text()))
        if rows:
            found.append((path.name.removeprefix("mutants-"), path, rows))
    for path in census.glob(TIMINGS_GLOB):
        found.append((path.name.removeprefix("shard-minutes-"), path,
                      json.loads(path.read_text())["shards"]))
    return [(path.relative_to(repo).as_posix(), rows)
            for _, path, rows in sorted(found, key=lambda f: f[0], reverse=True)]


def rerun_minutes(surface, baseline):
    """One lone re-run's minutes at a whole-set baseline of `baseline` minutes (#781): the
    baseline re-timed, then the mutant to its limit, the surface's minimum or
    TEST_TIMEOUT_MULTIPLIER baselines, whichever is more."""
    return baseline + max(MINIMUM_TEST_TIMEOUT[surface] / 60, TEST_TIMEOUT_MULTIPLIER * baseline)


def surface_measure(rows):
    """One surface's rows read: its mutants in all, the slowest shard's minutes a mutant,
    the largest fixed minutes of a shard that ended (a cancelled shard's wall says
    nothing of its fixed part), read without the lone re-runs the shard met when the
    measurement names them (`rerun_minutes`), one lone re-run's minutes at the
    surface's slowest whole-set baseline (`rerun`; None for a measurement that names no
    baseline, the rows before the reserve), and the most lone re-runs one of its shards
    ended (`reruns`)."""
    fixed = [r["fixed_minutes"] - r.get("rerun_minutes", 0.0) for r in rows
             if r.get("fixed_minutes") is not None]
    whole = [r["whole_set_baseline_minutes"] for r in rows
             if r.get("whole_set_baseline_minutes") is not None]
    return {"mutants": sum(r["mutants"] for r in rows),
            "per_mutant": max(r["mutant_minutes"] / r["mutants"] for r in rows if r["mutants"]),
            "fixed": round(max(fixed), 1) if fixed else None,
            "rerun": round(rerun_minutes(rows[0]["surface"], max(whole)), 1) if whole else None,
            "reruns": max(r.get("reruns") or 0 for r in rows)}


def shards_within(mutants, per_mutant, fixed, bound=SHARD_BOUND_MINUTES):
    """The fewest shards whose largest (the mutants spread evenly, the remainder one more)
    is expected to end within `bound`, and that shard's expected minutes."""
    if fixed + per_mutant > bound:
        raise SystemExit(f"a shard of one mutant is expected at {fixed + per_mutant:.0f} "
                         f"minutes, past the bound of {bound}: no count of shards fits")
    count = 1
    while math.ceil(mutants / count) * per_mutant + fixed > bound:
        count += 1
    return count, round(math.ceil(mutants / count) * per_mutant + fixed, 1)


def refuse_shard_past_bound(matrix, bound=SHARD_BOUND_MINUTES):
    """A complete run's matrix refused (`SystemExit`) before any shard starts when its longest
    estimated shard passes `bound`, SHARD_BOUND_MINUTES: the bound the plan counts a shard
    under, two thirds of the runner's limit, which the job's `timeout-minutes`
    (JOB_TIMEOUT_MINUTES) and the run step's stop (SHARD_DEADLINE_MINUTES) stand above. Each
    row's estimate is the plan's own (`shard_matrix`'s `estimated_minutes`)."""
    longest = max(matrix, key=lambda row: row["estimated_minutes"], default=None)
    if longest is not None and longest["estimated_minutes"] > bound:
        raise SystemExit(f"the complete run's shard {longest['surface']} {longest['shard']} is "
                         f"estimated at {longest['estimated_minutes']} minutes, past the bound of "
                         f"{bound} minutes a shard is planned under: no shard starts")


def derived_shards(repo=Path("."), sources=None, listed=None):
    """Each surface's count for a complete run from the measurement in the tree (#705's
    six-hour finding), with its expected longest shard and the measurement it reads; None
    when the tree holds no measurement under the two stages a complete run runs.

    A surface with two-stage rows reads its newest. A surface with one-pass rows alone
    reads its newest scaled by the largest growth measured on a surface that has both
    (its two-stage minutes a mutant over its one-pass minutes), the fixed minutes the
    largest of any two-stage surface. A two-stage surface whose measurement names its
    whole-set baseline holds lone re-runs inside its bound (`rerun_reserve`): RERUN_RESERVE,
    or the most one of its measured shards ended where that is more. A surface with neither
    reads its two-part estimate
    a mutant at ESTIMATE_TARGETS (`two_part_minutes_per_mutant`) scaled by the same
    growth (#705), and one with neither and no listing names COMPLETE_SHARDS with no
    longest shard, so the matrix counts it from its set (`complete_shards`). Every
    surface's mutants are the larger of its measurement's and its listing's, `listed`
    (SET_MUTANTS, the tree's, when the measurement is the tree's; none for `sources`
    given), so a set that grew since its measurement takes its listing's count (#705)."""
    if listed is None:
        listed = SET_MUTANTS if sources is None else {}
    sources = measured_sources(repo) if sources is None else sources
    newest = {}
    for path, rows in sources:
        for surface in SURFACES:
            for stages in (1, CONFIRMATION_STAGES):
                mine = [r for r in rows if r["surface"] == surface and r["stages"] == stages]
                if mine and (surface, stages) not in newest:
                    newest[(surface, stages)] = (path, surface_measure(mine))
    two = {s: newest[(s, CONFIRMATION_STAGES)] for s in SURFACES
           if (s, CONFIRMATION_STAGES) in newest}
    if not two:
        return None
    growth = max([m["per_mutant"] / newest[(s, 1)][1]["per_mutant"]
                  for s, (_, m) in two.items() if (s, 1) in newest] or [1.0])
    two_fixed = max((m["fixed"] for _, m in two.values() if m["fixed"] is not None),
                    default=None)
    if two_fixed is None:
        # #705's review: no two-stage shard of the measurement ended, so no fixed minutes
        # to plan from; the plan says so rather than failing on an empty sequence.
        raise SystemExit("no two-stage shard in docs/census ended: no fixed minutes to "
                         "plan a complete run from (#705)")
    derived = {}
    for surface in SURFACES:
        reserve = 0.0
        if surface in two:
            path, measure = two[surface]
            basis = f"{path}, two stages"
            fixed = two_fixed if measure["fixed"] is None else measure["fixed"]
            per_mutant = measure["per_mutant"]
            measured = measure["mutants"]
            if measure.get("rerun") is not None:
                held = max(RERUN_RESERVE, measure["reruns"])
                reserve = round(held * measure["rerun"], 1)
                basis += f", {held} lone re-runs reserved"
        elif (surface, 1) in newest:
            path, measure = newest[(surface, 1)]
            basis = f"{path}, one pass, times {growth:.2f}"
            fixed, per_mutant = two_fixed, measure["per_mutant"] * growth
            measured = measure["mutants"]
        elif surface not in listed:
            derived[surface] = {"shards": COMPLETE_SHARDS[surface], "longest": None,
                                "basis": "no measurement: counted from its set (complete_shards)"}
            continue
        else:
            basis = (f"no measurement: the two-part estimate at "
                     f"{ESTIMATE_TARGETS[surface]} targets, times {growth:.2f}")
            fixed = two_fixed
            per_mutant = two_part_minutes_per_mutant(surface, ESTIMATE_TARGETS[surface]) * growth
            measured = 0
        mutants = max(measured, listed.get(surface, 0))
        if mutants > measured and measured:
            basis += f", {mutants} mutants listed over {measured} measured"
        count, longest = shards_within(mutants, per_mutant, fixed + reserve)
        derived[surface] = {"shards": count, "longest": longest, "basis": basis,
                            "mutants": mutants,
                            "per_mutant": round(per_mutant, 3), "fixed": fixed,
                            "rerun_reserve": reserve}
    return derived


def timing(args):
    """A run's shard minutes from its artifacts (`gh run download`) and its jobs (`gh run
    view --json jobs`), in the rows `derived_shards` reads: for a run that did not complete,
    whose record the score job never writes. A shard the runner cancelled in stage two, or
    before it, has its stage-two minutes projected: its survivors of stage one times the
    surface's largest stage-two minutes a survivor among its shards that ran stage two."""
    jobs = {job["name"]: job for job in json.loads(Path(args.jobs).read_text())["jobs"]}
    def wall(job):
        start, end = (datetime.fromisoformat(job[k].replace("Z", "+00:00"))
                      for k in ("startedAt", "completedAt"))
        return (end - start).total_seconds() / 60
    def took(entry):
        return sum(p["duration"] for p in entry.get("phase_results", [])) / 60
    shards = []
    for manifest in shard_manifests(args.artifacts):
        data = json.loads(manifest.read_text())
        # #791's tail runs its shards in a job of its own name (#705's review).
        job = (jobs.get(f"Mutants ({data['surface']}, {data['shard']})")
               or jobs[f"Mutants tail ({data['surface']}, {data['shard']})"])
        candidates = json.loads((manifest.parent / "candidates.json").read_text())
        # The shard's own mutants alone, as `stage_entries` reads a pass: another shard's
        # `StructField` mutant on one of its lines is not its minutes (#705's review).
        own = {m["name"] for m in candidates}
        passes = {1: [0.0, 0], 2: [0.0, 0]}
        survivors = 0
        whole_set = None
        shard_name = f"{data['surface']} {data['shard']}"

        def entries_of(folder, where, stopped=False):
            """A pass's entries for its minutes. A file that cannot be read whole: a stopped
            pass's is said and gives no minutes (its shard did not end, and no mean reads
            its rows); any other is an error that names the pass and the file, never
            minutes read as none."""
            record = pass_record(folder / "outcomes.json", f"{shard_name}: {where}")
            if not isinstance(record, Unread):
                return record["outcomes"]
            if not stopped:
                raise SystemExit(f"{record.where}: {record.file_words()}: its minutes cannot "
                                 f"be read, and no timing is written")
            print(f"{record.where}: {record.file_words()}: a pass its shard's stop reached, "
                  f"its minutes are not read", flush=True)
            return []
        # Every pass the record names and every pass whose file is kept: a pass the record
        # names whose file is gone is read too, and refused.
        named = {(s.get("stage"), str(s.get("index"))): s for s in data.get("stages") or ()}
        for stage in (1, 2):
            kept = {p.parent.name
                    for p in (manifest.parent / "stage" / str(stage)).glob("*/outcomes.json")}
            for index in sorted(kept | {i for s, i in named if s == stage}):
                for entry in entries_of(manifest.parent / "stage" / str(stage) / index,
                                        f"stage {stage} pass {index}",
                                        bool(named.get((stage, index), {}).get("stopped"))):
                    if entry["scenario"] == "Baseline" and stage == 2:
                        # Stage two's baseline is the shard's whole set, the one a lone
                        # re-run times again.
                        whole_set = took(entry)
                    if entry["scenario"] == "Baseline" \
                            or entry["scenario"]["Mutant"]["name"] not in own:
                        continue
                    passes[stage][0] += took(entry)
                    passes[stage][1] += 1
                    survivors += stage == 1 and entry["summary"] == "MissedMutant"
        # The lone re-runs that ended (#781): each its re-timed baseline and its mutant.
        # A re-run the record names ended; one with a folder and no file was cut, no minutes.
        again = ({p.parent.name for p in (manifest.parent / "rerun").glob("*/outcomes.json")}
                 | {str(r.get("index")) for r in data.get("reruns") or ()})
        reruns = [sum(took(entry) for entry in entries_of(manifest.parent / "rerun" / index,
                                                          f"re-run {index}"))
                  for index in sorted(again)]
        ended = "complete" if job["conclusion"] == "success" else job["conclusion"]
        shards.append({"surface": data["surface"], "shard": data["shard"], "ended": ended,
                       "reruns": len(reruns), "rerun_minutes": round(sum(reruns), 1),
                       "whole_set_baseline_minutes": (None if whole_set is None
                                                      else round(whole_set, 1)),
                       "job_minutes": round(wall(job), 1), "mutants": len(candidates),
                       "stage_one_mutants": passes[1][1],
                       "stage_one_minutes": round(passes[1][0], 1), "survivors": survivors,
                       "stage_two_minutes": round(passes[2][0], 1) if passes[2][1] else None,
                       "stages": data.get("confirmation", 1),
                       "test_opt_level": test_opt_level(data)})
    # A survivor's stage-two minutes, read from the shards that ended (#705's review: a
    # shard cancelled inside stage two holds a part of its stage, no rate).
    per_survivor = {}
    for row in shards:
        if row["ended"] == "complete" and row["stage_two_minutes"] is not None \
                and row["survivors"]:
            rate = row["stage_two_minutes"] / row["survivors"]
            per_survivor[row["surface"]] = max(per_survivor.get(row["surface"], 0.0), rate)
    for row in shards:
        # A shard stopped inside stage one (#705's review): the stage's minutes and its
        # survivors so far read for its mutants in all, at the rate of the ones it judged.
        scale = 1.0
        if row["ended"] != "complete" and 0 < row["stage_one_mutants"] < row["mutants"]:
            scale = row["mutants"] / row["stage_one_mutants"]
            row["stage_one_projected"] = round(row["stage_one_minutes"] * scale, 1)
        one = row.get("stage_one_projected", row["stage_one_minutes"])
        if row["ended"] != "complete" and row["survivors"]:
            rate = per_survivor.get(row["surface"], max(per_survivor.values(), default=0.0))
            row["stage_two_projected"] = round(max(row["stage_two_minutes"] or 0.0,
                                                   row["survivors"] * scale * rate), 1)
        two = row.get("stage_two_projected", row["stage_two_minutes"] or 0.0)
        row["mutant_minutes"] = round(one + two, 1)
        row["fixed_minutes"] = (round(row["job_minutes"] - row["mutant_minutes"], 1)
                                if row["ended"] == "complete" else None)
    shards.sort(key=lambda r: ([*SURFACES, PROBE_REST].index(r["surface"]),
                               int(r["shard"].split("/")[0])))
    write_json(args.output, {"schema": PROBE_MEASURE_SCHEMA, "run_id": args.run_id,
                             "commit": args.commit, "shards": shards})
    return 0


def surface_minutes(surface, files, mode, base_files=None, targets=None):
    """A surface's estimated shard-minutes tonight: its files' mutants (the record's, else
    the record's mean per file, else a complete run's) at the minutes of its set (#685)."""
    known = [row["generated"] for row in (base_files or {}).values()
             if row.get("surface") == surface]
    if mode == "complete" and not known:
        mutants = COMPLETE_RUN_MUTANTS[surface]
    else:
        mean = sum(known) / len(known) if known else 20
        mutants = sum((base_files or {}).get(f, {}).get("generated", mean) for f in files)
    if targets is None:
        targets = SELECTION_AT_RATES[surface]
    return mutants * minutes_per_mutant(surface, targets)


def shard_matrix(files_by_surface, mode, base_files=None, surface_targets=None, derived=None,
                 probe_mutants=None, probe_passes=None, probe_listing=None, probe_measured=None,
                 probe_capped=()):
    """The matrix: a complete run's counts `derived` from the measured minutes in the tree
    (`derived_shards`, each row's estimate its surface's expected longest shard), else
    `complete_shards` over the sets as they stand; the night's by its estimated minutes,
    at most COMPLETE_SHARDS; a probe's by each surface's mutants (`probe_mutants`, the
    diff's or the file's, the tool's duplicates dropped), cut so each shard's stage one ends
    within PROBE_STAGE_ONE_SHARE of its job by the worst recorded stage-one costs
    (`probe_count`), each stage-one set's mutants in shards of their own where a surface's
    span two sets or more (`probe_assignment`): by each surface's listing (`probe_listing`, `probe_slots`) where given,
    else by its count and its distinct stage-one sets (`probe_passes`). A surface with none
    is given no shard; each row's estimate is its shard's stage one in minutes, and its
    budget what the runner bound charges it (`probe_budget_minutes`, by `probe_measured`,
    each surface's measured minutes; its job's limit for a surface with none). A surface in
    `probe_capped` holds a file whose stage one is capped and is charged as one
    (`probe_seconds`)."""
    matrix = []
    if probe_mutants is not None:
        for surface in [*SURFACES, PROBE_REST]:
            if not files_by_surface.get(surface):
                continue
            slots = (probe_listing or {}).get(surface)
            if slots is None:
                slots = uniform_slots(probe_mutants.get(surface, 0),
                                      (probe_passes or {}).get(surface))
            capped = surface in probe_capped
            count, shard_of = probe_assignment(surface, slots, capped)
            for i in range(count):
                mutants, passes = (shard_load(slots, i, count) if shard_of is None
                                   else assigned_load(slots, shard_of, i))
                matrix.append({"surface": surface, "shard": f"{i}/{count}",
                               "label": f"{surface}-{i}-{count}", "mutants": mutants,
                               "estimated_minutes": math.ceil(
                                   probe_stage_one_seconds(surface, mutants, passes,
                                                           capped) / 60),
                               "budget_minutes": probe_budget_minutes(surface, mutants,
                                                                      probe_measured)})
        return matrix
    counted = {s: (surface_targets or {}).get(s, SELECTION_AT_RATES[s])
               for s in SURFACES if files_by_surface.get(s)}
    complete = complete_shards(counted, {s: surface_minutes(
        s, files_by_surface[s], mode, base_files, counted[s]) for s in counted})
    for surface in [*SURFACES, PROBE_REST]:
        files = files_by_surface.get(surface, [])
        if not files:
            continue
        if surface == PROBE_REST:
            # #1187: a plan read without its listing (every probe's is listed since #1183,
            # #1183's fold): the rest in one shard, estimated at the dearest surface's
            # rate a mutant, 20 mutants a file, and the minutes of its set's binaries.
            targets = (surface_targets or {}).get(surface, 0)
            minutes = len(files) * 20 * (max(MINUTES_PER_MUTANT.values())
                                         + targets * MINUTES_PER_TARGET)
            matrix.append({"surface": surface, "shard": "0/1", "label": f"{surface}-0-1",
                           "estimated_minutes": round(minutes)})
            continue
        minutes = surface_minutes(surface, files, mode, base_files,
                                  (surface_targets or {}).get(surface))
        if mode == "complete" and derived and derived[surface]["longest"] is not None:
            count = derived[surface]["shards"]
            matrix += [{"surface": surface, "shard": f"{i}/{count}",
                        "label": f"{surface}-{i}-{count}",
                        "estimated_minutes": derived[surface]["longest"]} for i in range(count)]
            continue
        if mode == "complete":
            count = complete[surface]
        elif mode == PROBE_MODE:
            count = 1  # a probe's plan read without its listing (#705)
        else:
            count = min(COMPLETE_SHARDS[surface], max(1, math.ceil(minutes / NIGHT_SHARD_MINUTES)))
        # The label names the shard's artifact, which may not carry a slash.
        matrix += [{"surface": surface, "shard": f"{i}/{count}", "label": f"{surface}-{i}-{count}",
                    "estimated_minutes": round(minutes / count)} for i in range(count)]
    return matrix


def git(repo, *args):
    return subprocess.check_output(["git", *args], cwd=repo, text=True)


def assembled_at(repo, commit):
    """The assembled configuration of a commit's tree (`mutants_entries.assembled`): its
    `.cargo/mutants.toml` and the files of its `.cargo/mutants.d`, read from git; a commit
    older than the folder gives its `.cargo/mutants.toml` as it stood, one with neither
    the empty text."""
    def shown(path):
        found = subprocess.run(["git", "show", f"{commit}:{path}"], cwd=repo, text=True,
                               capture_output=True, check=False)
        return found.stdout if found.returncode == 0 else None

    listed = subprocess.run(["git", "ls-tree", "--name-only", commit, MUTANTS_ENTRIES],
                            cwd=repo, text=True, capture_output=True, check=False)
    names = [n for n in listed.stdout.split("\n") if n.endswith(".toml")]
    files = {Path(n).name: shown(n) for n in names} if names else None
    return mutants_entries.assembled(shown(MUTANTS_SETTINGS), files)


def probe_diff(repo, base, commit, measured=None):
    """A probe's diff (#705): `base` (a ref or a sha) resolved, its merge base with `commit`,
    the diff of `src/` from that merge base to `commit` (deleted files left out; renames not
    followed, so a renamed file is read as a new one, every line of it its own; the `a/` and
    `b/` prefixes cargo-mutants strips), the `src/` files it changes and the measured ones
    among them."""
    resolved = subprocess.run(["git", "rev-parse", "--verify", "--quiet", "--end-of-options",
                               f"{base}^{{commit}}"],
                              cwd=repo, capture_output=True, text=True, check=False)
    if not base.strip() or resolved.returncode != 0:
        raise SystemExit(f"the probe's base {base!r} names no commit (a branch is "
                         f"`origin/<name>` in the runner's checkout)")
    base_commit = resolved.stdout.strip()
    merged = subprocess.run(["git", "merge-base", base_commit, commit], cwd=repo,
                            capture_output=True, text=True, check=False)
    if merged.returncode != 0:
        raise SystemExit(f"the probe's base {base} shares no history with {commit}: no diff")
    merge_base = merged.stdout.strip()
    options = ["--no-color", "--no-ext-diff", "--no-renames", "--diff-filter=d",
               "--src-prefix=a/", "--dst-prefix=b/", merge_base, commit, "--", "src/"]
    src_files = sorted(git(repo, "diff", "--name-only", *options).split())
    measured = probe_files(repo) if measured is None else measured
    diff = git(repo, "diff", *options)
    files = [f for f in src_files if f in measured]
    # #514: a diff that leaves each measured file's shipped lines as they stood measures
    # nothing: each side is read with its own test-only items taken out (`shipped_lines`),
    # the base's text for what the diff deletes and the commit's for what it adds, so a
    # deleted line outside a test-only item, or a deleted attribute whose item now ships,
    # is a change like an added one. One such line and every file is measured, as before.
    test_only = bool(files) and all(
        shipped_lines(source_at(repo, merge_base, f)) == shipped_lines(source_at(repo, commit, f))
        for f in files)
    return {"ref": base, "base_commit": base_commit, "merge_base": merge_base,
            "src_files": src_files, "files": [] if test_only else files,
            "test_only": files if test_only else [], "diff": diff}


def source_at(repo, commit, path):
    """The text of `path` in `commit`'s tree, the empty text where the tree holds none (a
    file the diff adds has no line on its base's side)."""
    found = subprocess.run(["git", "show", f"{commit}:{path}"], cwd=repo, text=True,
                           capture_output=True, check=False)
    return found.stdout if found.returncode == 0 else ""


def shipped_lines(source):
    """The lines of `source` outside every test-only item (`test_only_lines`), in order: what
    a build outside the crate's tests is made of, as far as the reading can tell."""
    inside = test_only_lines(source)
    return [text for number, text in enumerate(source.split("\n"), 1) if number not in inside]


# An attribute that builds what it stands on in the crate's tests alone: `cfg(test)`, or
# `cfg(all(...))` with `test` among its own terms.
TEST_ONLY_ATTRIBUTE = re.compile(r"#\[cfg\((?:test|all\((?:[^()]|\([^()]*\))*\))\)\]")
# A line that is one attribute whole, as `code_lines` gives it.
ATTRIBUTE_LINE = re.compile(r"#\[.*\]")
# A character literal, and the opening of a raw string with its hashes.
CHARACTER_LITERAL = re.compile(r"'(?:\\(?:u\{[0-9a-fA-F_]{1,8}\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])'")
RAW_STRING_OPENING = re.compile(r'r(#*)"')


def test_only_attribute(text):
    """Whether `text` (a line, stripped) is a test-only attribute (TEST_ONLY_ATTRIBUTE)."""
    if not TEST_ONLY_ATTRIBUTE.fullmatch(text.replace(" ", "")):
        return False
    inner = text.replace(" ", "")[len("#[cfg("):-len(")]")]
    if inner == "test":
        return True
    depth, term, terms = 0, "", []
    for char in inner[len("all("):-1]:
        if char == "," and depth == 0:
            terms.append(term)
            term = ""
            continue
        depth += (char == "(") - (char == ")")
        term += char
    return "test" in [*terms, term]


def code_lines(source):
    """`source`'s lines with what is no code blanked: a comment whole, and what stands
    between the two quotes of a string or a character literal (a raw string's `r` and hashes
    too), so a brace, a quote or an attribute's text inside one is none. None where the
    source ends inside a string or a block comment: the reading cannot place its lines."""
    pieces, i, size = [], 0, len(source)
    while i < size:
        char, pair = source[i], source[i:i + 2]
        raw = RAW_STRING_OPENING.match(source, i) if char == "r" else None
        literal = CHARACTER_LITERAL.match(source, i) if char == "'" else None
        if pair == "//":
            end = source.find("\n", i)
            end = size if end < 0 else end
            quoted = False
        elif pair == "/*":
            depth, end = 1, i + 2
            while depth and end < size:
                step = source[end:end + 2]
                depth += (step == "/*") - (step == "*/")
                end += 2 if step in ("/*", "*/") else 1
            if depth:
                return None
            quoted = False
        elif char == '"':
            end = i + 1
            while end < size and source[end] != '"':
                end += 2 if source[end] == "\\" else 1
            if end >= size:
                return None
            end, quoted = end + 1, True
        elif raw:
            close = source.find('"' + raw[1], raw.end())
            if close < 0:
                return None
            end, quoted = close + 1 + len(raw[1]), True
        elif literal:
            end, quoted = literal.end(), True
        else:
            pieces.append(char)
            i += 1
            continue
        blank = re.sub(r"[^\n]", " ", source[i:end])
        pieces.append('"' + blank[1:-1] + '"' if quoted else blank)
        i = end
    return "".join(pieces).split("\n")


def test_only_lines(source):
    """The 1-based lines of `source` inside a test-only item (#514): a test-only attribute
    (`test_only_attribute`), the comment lines and the one-line attributes standing right
    above it with no blank line between, the attributes after it, and the one item it is on
    to that item's own end (`item_end`): a field, an arm or a statement under the attribute
    is that one item, and what follows it is outside. Strings, characters and comments are
    read as no code (`code_lines`). A line the reading cannot place is outside: an item whose
    end it cannot tell is no test-only item, attribute and all."""
    code = code_lines(source)
    if code is None:
        return set()
    lines = source.split("\n")
    inside = set()
    for at, text in enumerate(code):
        if not test_only_attribute(text.strip()):
            continue
        start = at
        while start > 0 and lines[start - 1].strip() and (
                not code[start - 1].strip()
                or ATTRIBUTE_LINE.fullmatch(code[start - 1].strip())):
            start -= 1
        end = item_end(code, at + 1)
        if end is not None:
            inside.update(range(start + 1, end + 2))
    return inside


def item_end(code, at):
    """The index of the line where the one item beginning at line index `at` of `code`
    (`code_lines`; after any more attributes or comments) ends: at the first `;`, `,` or
    closing `}` that stands outside every brace, parenthesis and bracket the item opened (a
    statement's `;`, the `,` of a field, an arm or an element, the `}` of a block or a body),
    where nothing but a `;` or a `,` after a `}` follows it on its line; a `,` between a
    type's angle brackets on one line is passed (`in_angles`). None where the reading cannot
    tell the end: the source or the enclosing item closes first (a last field or arm with no
    comma), or code follows the end on its line (`} else {`, a pattern's braces before its
    arm's `=>`, two fields on one line). An end read too early (a `,` ending a line of a
    `where` clause) leaves lines outside, never a shipped line inside."""
    depth = nest = 0
    for index in range(at, len(code)):
        text = code[index]
        if depth == 0 and nest == 0 and (
                not text.strip() or ATTRIBUTE_LINE.fullmatch(text.strip())):
            continue
        for i, char in enumerate(text):
            if char in "([":
                nest += 1
            elif char in ")]":
                nest -= 1
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            if depth < 0 or nest < 0:
                return None
            if depth == 0 and nest == 0 and char in "};,":
                rest = text[i + 1:].strip()
                if char == "," and rest and in_angles(text[:i]):
                    continue
                return index if not rest or (char == "}" and rest in (";", ",")) else None
    return None


def in_angles(before):
    """Whether a `,` with code after it on its line stands between a type's angle brackets
    (`Result<A, B>`), by what is `before` it on the line: more `<` than `>`, an arrow's `>`
    aside. Such a comma ends no item; any other with code after it is an end the reading
    cannot tell (`item_end`)."""
    text = before.replace("->", "  ").replace("=>", "  ")
    return text.count("<") > text.count(">")


def probe_diff_text(found):
    """The probe's line on its diff: what it measures, or why it measures nothing."""
    against = f"the diff against {found['ref']} (from the merge base `{found['merge_base']}`)"
    if not found["src_files"]:
        return (f"Mode: a probe of {against}: it adds or changes no line of `src/` (a deleted "
                f"file is left out): nothing to mutate, no shard runs.")
    if found.get("test_only"):
        named = ", ".join(f"`{f}`" for f in found["test_only"])
        return (f"Mode: a probe of {against}: it changes {named}, no line outside a test-only "
                f"item (`#[cfg(test)]` or `#[cfg(all(test, ...))]` and the item under it): "
                f"nothing to mutate, no shard runs.")
    if not found["files"]:
        named = ", ".join(f"`{f}`" for f in found["src_files"])
        return (f"Mode: a probe of {against}: it changes {named}, no file a probe measures "
                f"(each a test-only module): nothing to mutate, no shard runs.")
    return (f"Mode: a probe of {against}: {len(found['files'])} files a probe measures (#1187), "
            + ", ".join(f"`{f}`" for f in found["files"]) + ".")


def probe_seconds(surface, fate, capped=False):
    """The worst recorded seconds of `fate` on a probe's surface (PROBE_RECORDED_SECONDS); a
    surface with no record of it takes the dearest recorded at its own test opt-level
    (`surface_test_opt_level`, #1183: a figure measured at one level is no charge of a surface
    run at another) among the surfaces' rows and PROBE_UNRECORDED_SECONDS (at the test
    profile's own level), the dearest of every level where none of its own records it;
    `rest`'s row is no peer (#514: its `--lib` is the whole crate's). A `capped` stage one
    (#1639, `capped_stage_one`: `--lib` and at most PROBE_STAGE_ONE_ROWS_MOST of the file's own
    rows) is charged no less than PROBE_UNRECORDED_SECONDS, recorded on stage ones of `--lib`
    and at most PROBE_STAGE_ONE_ROWS_MOST rows."""
    recorded = PROBE_RECORDED_SECONDS.get(surface, {})
    if fate in recorded:
        seconds = recorded[fate]
    else:
        level = surface_test_opt_level(surface)
        rows = [(surface_test_opt_level(name), row) for name, row
                in PROBE_RECORDED_SECONDS.items() if name != PROBE_REST and fate in row]
        if fate in PROBE_UNRECORDED_SECONDS:
            rows.append((TEST_OPT_LEVEL_DEFAULT, PROBE_UNRECORDED_SECONDS))
        peers = [row[fate] for at, row in rows if at == level]
        seconds = max(peers or [row[fate] for _, row in rows])
    if capped and fate in PROBE_UNRECORDED_SECONDS:
        seconds = max(seconds, PROBE_UNRECORDED_SECONDS[fate])
    return seconds


def share_of(mutants, share):
    """The most of `mutants` a recorded worst share (`(part, whole)`) can hold."""
    return -(-mutants * share[0] // share[1])


def probe_rerun_seconds(surface):
    """The most one lone re-run of a timeout can take on a probe's surface (#781): the whole
    set's baseline re-timed, the mutant's build, then its tests to their limit, the surface's
    minimum or TEST_TIMEOUT_MULTIPLIER whole-set baselines, whichever is more."""
    minimum = minimum_test_timeout(surface)
    whole = probe_seconds(surface, "whole_baseline")
    return whole + probe_seconds(surface, "pass") + max(minimum, TEST_TIMEOUT_MULTIPLIER * whole)


# By the recorded costs a lone re-run of the whole set takes up to 2,478 seconds on beef and
# 2,642 on rest and every unrecorded surface, so it fits only when stage one ends within about
# 9 and 6 minutes of the run step. The probe of 2026-12-09 (run 48334896167, the diff of
# #1510's first canary) ended every shard's stage one inside 20 of its 50 minutes and still
# left all five of its timeouts TIMEOUT, NOT RE-RUN by that figure. Each of the five had timed
# out in a stage-one pass whose baseline took 6.5 to 10.8 seconds to build and 15.2 to 26.0 to
# test; re-run in that set, the most it can take is under seven minutes
# (`measured_rerun_seconds`), so a probe's shard re-runs a stage-one timeout in its own set and
# bounds the re-run by its own pass's baseline.
#
# The margin on a measured baseline: the re-run's baseline is timed again before the mutant,
# and the timeout cargo-mutants derives is TEST_TIMEOUT_MULTIPLIER times that new baseline. One
# set's baseline differed at most 2.06 times between the canary's seven runners (beef_stream.rs'
# set, 87.5 to 180.3 seconds of tests; decoder.rs' 14.0 to 26.1, 1.86 times); the re-run's is
# timed on the runner that timed its pass, minutes later, so twice the measurement bounds it.
# The bound only decides whether a re-run starts: one that runs past it is stopped by the
# shard's own deadline and is TIMEOUT, NOT RE-RUN, as before.
RERUN_BASELINE_MARGIN = 2


def minimum_test_timeout(surface):
    """The floor of a test timeout on a surface (`timeout_args`'): the dearest floor on `rest`
    and on a surface with none of its own."""
    if surface == PROBE_REST:
        return max(MINIMUM_TEST_TIMEOUT.values())
    return MINIMUM_TEST_TIMEOUT.get(surface, max(MINIMUM_TEST_TIMEOUT.values()))


def phase_seconds(entry, phase):
    """An outcome's seconds in one phase (`Build`, `Test`), 0 where it has none."""
    return sum(p["duration"] for p in entry.get("phase_results") or () if p["phase"] == phase)


def measured_rerun_seconds(out, entry, surface):
    """The most a timed-out mutant's lone re-run in the set of the pass that timed it out (the
    pass whose output is `out`) can take, by that pass's own baseline: the baseline timed again
    (RERUN_BASELINE_MARGIN times the measured build and tests), the mutant's build (the margin
    times its own build in the pass), then its tests to their limit, the surface's floor or
    TEST_TIMEOUT_MULTIPLIER times the re-timed tests, whichever is more. None where the pass's
    baseline cannot be read: a file `pass_record` cannot give whole is said in a line that
    names the pass and the file, and the caller costs the re-run by the recorded worst of a
    whole-set re-run (`rerun_fits`)."""
    record = pass_record(Path(out) / "outcomes.json", pass_name(out))
    if isinstance(record, Unread):
        print(f"{record.where}: {record.file_words()}: no baseline of it is read, and a lone "
              f"re-run of its timeout is costed by the recorded worst", flush=True)
        return None
    outcomes = record["outcomes"]
    base = [e for e in outcomes if e.get("scenario") == "Baseline" and e.get("summary") == "Success"]
    if not base:
        return None
    build, tests = phase_seconds(base[0], "Build"), phase_seconds(base[0], "Test")
    if tests <= 0:
        return None
    return rerun_bound(build, tests, phase_seconds(entry, "Build"), surface)


def rerun_bound(build, tests, mutant_build, surface):
    """`measured_rerun_seconds` from its three figures: a pass's baseline build and tests and
    the mutant's own build, each in seconds."""
    margin = RERUN_BASELINE_MARGIN
    return (margin * (build + tests) + margin * mutant_build
            + max(minimum_test_timeout(surface), TEST_TIMEOUT_MULTIPLIER * margin * tests))


def rerun_fits(seconds_left, surface, cost=None):
    """A probe's shard re-runs a timeout alone only when the most that re-run can take is
    inside what its deadline leaves: `cost`, its own pass's measured bound
    (`measured_rerun_seconds`), or the recorded worst of a whole-set re-run where none was
    measured; otherwise the timeout stands as the mutant's outcome."""
    return seconds_left >= (probe_rerun_seconds(surface) if cost is None else cost)


def probe_stage_one_seconds(surface, mutants, passes=None, capped=False):
    """The most a probe's shard of `mutants` of the surface's can take from its run step's
    start to the end of its stage one, by the worst recorded stage-one costs: its listings,
    a stage-one baseline for each of its `passes` (its mutants' distinct stage-one sets, a
    set's duplicated mutants a pass of their own; one a mutant when not given), every
    mutant's stage one, and the recorded worst share timing out at the timeout's cost;
    `capped`, a surface holding a capped file, charged as one (`probe_seconds`)."""
    if mutants <= 0:
        return 0
    passes = mutants if passes is None else max(1, min(mutants, passes))
    one = probe_seconds(surface, "stage_one", capped)
    return (PROBE_LISTING_SECONDS + passes * probe_seconds(surface, "baseline", capped)
            + mutants * one
            + share_of(mutants, PROBE_TIMEOUT_SHARE)
            * max(0, probe_seconds(surface, "timeout", capped) - one))


def probe_stage_one_bound():
    """The seconds a probe's stage one may take by the plan, from the run step's start: its
    share of the job's limit (PROBE_STAGE_ONE_SHARE) less the setup before the step."""
    share = PROBE_JOB_TIMEOUT_MINUTES * 60 * PROBE_STAGE_ONE_SHARE[0] // PROBE_STAGE_ONE_SHARE[1]
    return share - PROBE_SETUP_MINUTES * 60


def stage_two_seconds(surface, survivors, passes=1):
    """The most stage two on `survivors` can take on a probe's surface: the whole set's
    baseline for each of its `passes`, then each survivor."""
    if survivors <= 0:
        return 0
    return (passes * probe_seconds(surface, "whole_baseline")
            + survivors * probe_seconds(surface, "survivor"))


def stage_two_fits(seconds_left, surface, survivors, passes=1):
    """A probe's shard runs stage two on `survivors` only when the most it can take is
    inside what its deadline leaves; a survivor left out is named, not confirmed."""
    return seconds_left >= stage_two_seconds(surface, survivors, passes)


def uniform_slots(mutants, passes=None):
    """A surface's listing as `probe_slots` writes it, read from a count alone: its mutants
    spread over `passes` stage-one sets in turn (one a mutant when not given), none a
    duplicate."""
    sets = mutants if passes is None else max(1, passes)
    return [(i % sets, False) for i in range(mutants)]


def shard_load(slots, index, count):
    """Shard `index` of `count` round-robin shards of a listing (`probe_slots`): its mutants
    (a dropped duplicate held by none) and its stage-one passes (its distinct sets, and one
    more for each set holding a mutant the tool lists twice, run in a pass of its own)."""
    mine = [slot for slot in slots[index::count] if slot is not None]
    return len(mine), len({(key, twin) for key, twin in mine})


def probe_count(surface, slots, capped=False):
    """A surface's shards in a probe: none for no mutant, else the fewest round-robin shards
    whose stage one each ends inside `probe_stage_one_bound` by the worst recorded costs
    (`probe_stage_one_seconds`), one a listed mutant at most."""
    if not any(slot is not None for slot in slots):
        return 0
    bound = probe_stage_one_bound()
    for count in range(1, len(slots) + 1):
        if all(probe_stage_one_seconds(surface, *shard_load(slots, i, count), capped) <= bound
               for i in range(count)):
            return count
    return len(slots)


def probe_assignment(surface, slots, capped=False):
    """A surface's shards in a probe and, where its mutants span two stage-one sets or more,
    the shard of each listed mutant (#514): each set's mutants (in the tool's order) in
    round-robin shards of their own, as many as `probe_count` gives that set alone, the sets
    in the order the listing first names them, so every shard runs one stage-one pass and
    one baseline (a second only for a mutant the tool lists twice), wherever that runs fewer
    stage-one passes in all than the surface's round-robin shards (`probe_count`) would.
    Returns the count and the list of each listed position's shard (None for a dropped later
    copy), or the round-robin count and None where one set holds every mutant or the
    round-robin shards run no more passes (a diff whose mutants fit one shard: its sets'
    shards would run as many baselines, each in a job of its own), as before.

    Why: a shard of round-robin positions over a listing of several sets holds a mutant of
    nearly every set, and runs a pass and a baseline for each. The probes of #1763's head
    (runs 50440739541 and 50457975173) ran three passes in each of their 14 `rest` shards,
    each pass's baseline the whole `--lib` at opt-level 0 (151 to 398 seconds of tests),
    and two shards of each reached their deadline in their third."""
    keys = list(dict.fromkeys(slot[0] for slot in slots if slot is not None))
    count = probe_count(surface, slots, capped)
    if len(keys) < 2:
        return count, None
    shard_of, base = [None] * len(slots), 0
    for key in keys:
        positions = [i for i, slot in enumerate(slots) if slot is not None and slot[0] == key]
        own = probe_count(surface, [slots[i] for i in positions], capped)
        for j, i in enumerate(positions):
            shard_of[i] = base + j % own
        base += own
    if (sum(assigned_load(slots, shard_of, i)[1] for i in range(base))
            >= sum(shard_load(slots, i, count)[1] for i in range(count))):
        return count, None
    return base, shard_of


def assigned_load(slots, shard_of, index):
    """Shard `index`'s mutants and stage-one passes where the plan assigns each listed mutant
    its shard (`probe_assignment`), as `shard_load` counts them."""
    mine = [slot for slot, shard in zip(slots, shard_of) if shard == index]
    return len(mine), len({(key, twin) for key, twin in mine})


def probe_runner_bound(text=None):
    """A probe's runner bound in minutes and why (#1183): PROBE_RUNNER_MINUTES, or the
    dispatch's `probe_runner_hours`, an integer from the default's hours to
    PROBE_RUNNER_HOURS_MOST, which raises it for one run."""
    text = (text or "").strip()
    if not text:
        return PROBE_RUNNER_MINUTES, f"the default, {PROBE_RUNNER_MINUTES // 60} runner-hours"
    low = PROBE_RUNNER_MINUTES // 60
    if not re.fullmatch(r"[0-9]+", text) or not low <= int(text) <= PROBE_RUNNER_HOURS_MOST:
        raise SystemExit(f"probe_runner_hours: `{text}` is not an integer from {low} to "
                         f"{PROBE_RUNNER_HOURS_MOST} (it raises a probe's bound of {low} "
                         f"runner-hours for one run)")
    return int(text) * 60, f"the dispatch input probe_runner_hours={int(text)}"


def probe_measures(directory=None):
    """Each surface's measured minutes of a probe's shard, from every measure kept beside
    this script (PROBE_MEASURES_DIR, one `timing` file a run): the mean fixed minutes a shard
    and the mean minutes a mutant over its measured shards, with their count, their mutants
    and the runs they came from. A run's rows of a surface are read only where every shard
    of that surface in it ended (a shard its stop or a cancel reached is the dearest one, and
    a mean without it reads low), and only where every one of them ran its tests at the
    opt-level the surface's shards run at today (`surface_test_opt_level`; a row with no
    level is the test profile's own, 0): a measure of one level is never averaged with
    another's (#1183), and `probe_measures_left_out` names each run left out so. A surface
    no file measures has no entry. A file that is no `timing` output of the schema read here
    (PROBE_MEASURE_SCHEMA) stops the plan, never a measure read in another form's fields."""
    rows, runs = {}, {}
    for run_id, surface, mine, level in probe_measure_rows(directory):
        if level != surface_test_opt_level(surface):
            continue
        rows.setdefault(surface, []).extend(mine)
        runs.setdefault(surface, []).append(run_id)
    return {surface: {"fixed": round(sum(r["fixed_minutes"] for r in mine) / len(mine), 2),
                      "per_mutant": round(sum(r["mutant_minutes"] for r in mine)
                                          / sum(r["mutants"] for r in mine), 3),
                      "shards": len(mine), "mutants": sum(r["mutants"] for r in mine),
                      "runs": runs[surface]}
            for surface, mine in sorted(rows.items())}


def probe_measures_left_out(directory=None):
    """The measures `probe_measures` does not read for their opt-level (#1183): by surface,
    each run whose rows of it ran their tests at another level than the surface's shards
    run at today, with that level (a row with no level 0, a run's rows at two levels
    `mixed`). The plan prints them beside its measures."""
    left = {}
    for run_id, surface, _, level in probe_measure_rows(directory):
        if level != surface_test_opt_level(surface):
            left.setdefault(surface, []).append({"run": run_id, "test_opt_level": level})
    return dict(sorted(left.items()))


def probe_measure_rows(directory=None):
    """Every run's rows of each surface a measure kept beside this script holds, as
    (run, surface, rows, the rows' opt-level), where every shard of that surface in the run
    ended with its fixed minutes and a mutant at least; the level is `mixed` where the
    rows ran at two. A file of another schema stops the plan (`probe_measures`)."""
    directory = PROBE_MEASURES_DIR if directory is None else Path(directory)
    found = []
    for path in sorted(directory.glob("*.json")):
        data = json.loads(path.read_text())
        if not isinstance(data, dict) or data.get("schema") != PROBE_MEASURE_SCHEMA:
            raise SystemExit(f"{path.name}: not a {PROBE_MEASURE_SCHEMA} measure")
        by_surface = {}
        for row in data["shards"]:
            by_surface.setdefault(row["surface"], []).append(row)
        for surface, mine in by_surface.items():
            if any(row.get("ended") != "complete" or row.get("fixed_minutes") is None
                   or not row.get("mutants") for row in mine):
                continue
            levels = {str(row.get("test_opt_level", TEST_OPT_LEVEL_DEFAULT)) for row in mine}
            found.append((str(data["run_id"]), surface, mine,
                          levels.pop() if len(levels) == 1 else "mixed"))
    return found


def probe_budget_minutes(surface, mutants, measured=None):
    """What the runner bound charges a probe's shard of `mutants` of the surface's: its
    surface's measured minutes (`probe_measures`: the fixed minutes a shard and the minutes a
    mutant) and PROBE_BUDGET_MARGIN over them, rounded up, never more than its job's limit;
    the job's limit for a surface with no measure."""
    measure = (measured or {}).get(surface)
    if measure is None:
        return PROBE_JOB_TIMEOUT_MINUTES
    expected = measure["fixed"] + measure["per_mutant"] * mutants
    over, under = PROBE_BUDGET_MARGIN
    return min(PROBE_JOB_TIMEOUT_MINUTES, math.ceil(round(expected * over / under, 6)))


def shard_budget(row):
    """A probe's matrix row's charge against the runner bound: its `budget_minutes`, its
    job's limit for a row planned without one."""
    return row.get("budget_minutes", PROBE_JOB_TIMEOUT_MINUTES)


def shard_label(surface, shard):
    """A shard's label, its name in a plan, a score and a dispatch of `probe_shards`:
    `<surface>-<index>-<count>` (the artifact's name less `mutants-`, which carries no
    slash)."""
    return f"{surface}-{shard.replace('/', '-')}"


def probe_cut(matrix, names=None, bound=PROBE_RUNNER_MINUTES, in_parts=True, shard_of=None):
    """A probe's matrix within its runner bound, and what it leaves out: the shards whose
    budgeted minutes (`shard_budget`) fit inside `bound`. The money groups
    (PROBE_MONEY_SURFACES) are funded whole before any other, every shard of theirs kept; the
    minutes left are shared among the other surfaces by their budgeted minutes (one shard
    each to begin with, then each surface's share of the minutes left, then the largest
    remainders, a shard more wherever one still fits), each of those keeping its shards in
    the matrix's order (a whole plan's round-robin shards from 0, so what it keeps is a
    uniform sample of its mutants; a named part's from its lowest index). A shard is kept and
    cut by its label, never by its index: a dispatch of `probe_shards` hands a part of a
    surface's shards, which begins at any index. A matrix whose every shard fits is kept
    whole. The shares are exact fractions, so two surfaces with equal remainders are taken in
    the matrix's order; the cut before the budget compared floats, and such a tie could fall
    to either. `names` each surface's listing in the tool's order, None at a dropped
    duplicate; a left-out mutant is named by it (round-robin: the i-th listed is shard
    i mod n's; for a surface in `shard_of`, the shard the plan assigned it, `probe_assignment`,
    whose leading shards hold the sets the listing names first). `in_parts` whether the plan's shards can be dispatched in parts by
    `probe_shards` (a diff's can, a file's cannot), for the refusal's words.

    Refuses (`SystemExit`, `money_refusal`'s words) a matrix whose money groups' shards alone
    are budgeted past `bound`: no shard of theirs is cut, and the refusal says the hours
    that hold them. Refuses (`no_shard_refusal`'s words) a bound that holds no shard at all:
    a plan with mutants left out and no shard would judge nothing."""
    if sum(shard_budget(row) for row in matrix) <= bound:
        return matrix, {}
    order = list(dict.fromkeys(row["surface"] for row in matrix))
    costs = {s: [shard_budget(row) for row in matrix if row["surface"] == s] for s in order}
    funded = [s for s in order if s in PROBE_MONEY_SURFACES]
    if sum(sum(costs[s]) for s in funded) > bound:
        raise SystemExit(money_refusal(costs, funded, bound, in_parts))
    kept = {s: len(costs[s]) if s in funded else 0 for s in order}
    left = bound - sum(sum(costs[s]) for s in funded)
    for s in order:
        if s not in funded and costs[s][0] <= left:
            kept[s], left = 1, left - costs[s][0]
    rest = {s: sum(costs[s][kept[s]:]) for s in order}
    total = sum(rest.values())
    # Exact shares: a surface's whole shards inside its share of the minutes left.
    shares = {s: Fraction(left * rest[s], total) if total else Fraction(0) for s in order}
    spare = {}
    for s in order:
        taken = 0
        while kept[s] < len(costs[s]) and taken + costs[s][kept[s]] <= shares[s]:
            taken += costs[s][kept[s]]
            kept[s] += 1
        spare[s] = shares[s] - taken
        left -= taken
    by_remainder = sorted(order, key=lambda s: (-spare[s], order.index(s)))
    added = True
    while added:
        added = False
        for s in by_remainder:
            if kept[s] < len(costs[s]) and costs[s][kept[s]] <= left:
                kept[s], left, added = kept[s] + 1, left - costs[s][kept[s]], True
    if not any(kept.values()):
        raise SystemExit(no_shard_refusal(matrix, bound))
    # The labels kept: each surface's leading shards as the matrix holds them.
    seen: Counter = Counter()
    held = set()
    for row in matrix:
        seen[row["surface"]] += 1
        if seen[row["surface"]] <= kept[row["surface"]]:
            held.add(shard_label(row["surface"], row["shard"]))
    within, left_out = [], {}
    for row in matrix:
        if shard_label(row["surface"], row["shard"]) in held:
            within.append(row)
            continue
        index, count = (int(x) for x in row["shard"].split("/"))
        out = left_out.setdefault(row["surface"], {"shards": [], "mutants": 0, "names": []})
        out["shards"].append(row["shard"])
        out["mutants"] += row.get("mutants", 0)
        listed = (names or {}).get(row["surface"])
        assigned = (shard_of or {}).get(row["surface"])
        if listed is not None:
            out["names"] += [n for i, n in enumerate(listed) if n is not None and (
                i % count == index if assigned is None else assigned[i] == index)]
    for out in left_out.values():
        out["names"].sort()
    return within, left_out


def money_refusal(costs, funded, bound, in_parts=True):
    """The plan's refusal of a probe whose money groups do not fit its bound (`probe_cut`):
    `costs` each surface's shards' budgeted minutes, `funded` the money groups among them.
    It names the groups, their shards and minutes, and the dispatch that runs them: the
    hours `probe_runner_hours` needs for them and for every shard planned, or, past the most
    that input allows (PROBE_RUNNER_HOURS_MOST), the shards in parts by `probe_shards`.
    A probe of a file runs whole (`in_parts` False): its refusal names the hours alone, and
    past the most the input allows it says no dispatch holds the file."""
    money = sum(sum(costs[s]) for s in funded)
    need, every = math.ceil(money / 60), math.ceil(sum(map(sum, costs.values())) / 60)
    groups = ", ".join(f"{s} {plural(len(costs[s]), 'shard')}" for s in funded)
    if need > PROBE_RUNNER_HOURS_MOST:
        how = (f"probe_runner_hours allows {PROBE_RUNNER_HOURS_MOST} at most: "
               + ("dispatch the plan's shards in parts with probe_shards" if in_parts
                  else "a probe of a file runs whole, so no dispatch holds this one"))
    else:
        how = (f"dispatch it with probe_runner_hours={need}"
               + ("" if every == need or every > PROBE_RUNNER_HOURS_MOST
                  else f" ({every} holds every shard planned)")
               + (", or its shards in parts with probe_shards" if in_parts else ""))
    return (f"a probe funds its money groups whole and cuts none of their shards: {groups} "
            f"are budgeted {money} minutes, past the bound of {bound} ({need} runner-hours "
            f"hold them); {how}")


def no_shard_refusal(matrix, bound):
    """The plan's refusal of a probe whose bound holds no shard (`probe_cut`): every shard
    would be left out, so the run would judge nothing. It names the shard a bound reaches
    before any other (a surface's shards are kept from its leading one, so the least
    budgeted of the surfaces' leading shards, the matrix's order between equals), the
    minutes that hold it and the `probe_runner_hours` that give them."""
    leading: dict[str, dict] = {}
    for row in matrix:
        leading.setdefault(row["surface"], row)
    row = min(leading.values(), key=shard_budget)
    cost = shard_budget(row)
    hours = max(math.ceil(cost / 60), PROBE_RUNNER_MINUTES // 60)
    return (f"a probe's bound of {bound} minutes holds no shard of this plan, so the run would "
            f"judge nothing: the shard a bound reaches before any other, "
            f"{shard_label(row['surface'], row['shard'])}, is budgeted {cost} minutes; a bound "
            f"of {cost} minutes holds it (probe_runner_hours={hours})")


def named_shards(matrix, text):
    """A probe's matrix cut to the shards its dispatch names (`probe_shards`): `text` their
    labels as the plan and the score print them (`<surface>-<index>-<count>`, the artifact's
    name less `mutants-`), apart by commas or spaces. Returns the rows named, in the matrix's
    order, and the rows not named by surface (their shards and their mutants): those are
    another dispatch's, which this run neither runs nor judges.

    Refuses (`SystemExit`) a text that names no shard, and a label that is no shard of the
    plan, each named beside the plan's shards a surface."""
    labels = [label for label in re.split(r"[,\s]+", text.strip()) if label]
    by_label = {row["label"]: row for row in matrix}
    unknown = sorted(set(labels) - set(by_label))
    if not labels or unknown:
        planned = Counter(row["surface"] for row in matrix)
        held = ", ".join(f"{s}-0-{n} to {s}-{n - 1}-{n}" for s, n in planned.items()) or "none"
        raise SystemExit("probe_shards names " + (", ".join(unknown) if unknown else "no shard")
                         + f": no shard of this plan, whose shards are {held}")
    others = {}
    for row in matrix:
        if row["label"] not in labels:
            out = others.setdefault(row["surface"], {"shards": [], "mutants": 0})
            out["shards"].append(row["shard"])
            out["mutants"] += row.get("mutants", 0)
    return [row for row in matrix if row["label"] in labels], others


def shard_sizes(mutants, count):
    """The mutants of each of `count` round-robin shards of `mutants`, shard 0 first."""
    return [mutants // count + (1 if i < mutants % count else 0) for i in range(count)]


def probe_listing(repo, surface, files, tests, diff=None):
    """The number of mutants a probe judges of a surface's files: the tool's listing
    (`probe_entries`), a mutant it lists twice counted once (`kept_entries`)."""
    return len(kept_entries(probe_entries(repo, surface, files, tests, diff))[0])


def probe_names(repo, surface, files, tests, diff=None):
    """The mutants the tool lists for a surface's files in a probe, by name in its order."""
    return [m["name"] for m in probe_entries(repo, surface, files, tests, diff)]


def probe_entries(repo, surface, files, tests, diff=None):
    """The mutants the tool lists for a surface's files in a probe, in its order: the
    shard's own command (`mutation_args`) as one shard of one, with `--in-diff` on a probe of
    a diff's diff (none for a probe of a file), `--list` alone, nothing built. cargo-mutants
    27.1.0 prints nothing when the diff meets no mutant."""
    command = mutation_args(surface, "0/1", files, tests)
    if diff is not None:
        command += ["--in-diff", str(Path(diff).resolve())]
    command = with_config(command) + ["--list", "--json"]
    listed = subprocess.run(command, cwd=repo, text=True, capture_output=True, check=False)
    if listed.returncode != 0:
        where = "on the probe's diff" if diff is not None else "of the probe's file"
        raise SystemExit(f"the listing of the {surface} mutants {where} failed "
                         f"({listed.returncode}): {listed.stderr.strip()[-2000:]}")
    return json.loads(listed.stdout) if listed.stdout.strip() else []


def mutant_key(mutant):
    """What makes a listed mutant the same mutation as another: its file, its line and column
    and its replacement. The tool lists a source compiled under two module paths
    (as `src/primitives/mod.rs` compiled `bignum_engine.rs` until #514's switch) once a path, two entries the
    same in every field; a mutant without a span is told apart by its name."""
    span = (mutant.get("span") or {}).get("start")
    if span is None or "file" not in mutant:
        return ("name", mutant.get("name"))
    return (mutant["file"], span.get("line"), span.get("column"), mutant.get("replacement"))


def kept_entries(entries):
    """A listing with each mutation once: the first entry of each `mutant_key` kept, and the
    positions (in the listing's order) of the later entries dropped."""
    seen, kept, dropped = set(), [], []
    for index, mutant in enumerate(entries):
        key = mutant_key(mutant)
        if key in seen:
            dropped.append(index)
            continue
        seen.add(key)
        kept.append(mutant)
    return kept, dropped


def twins(entries):
    """The keys the tool lists more than once."""
    counted = Counter(mutant_key(m) for m in entries)
    return {key for key, count in counted.items() if count > 1}


def probe_slots(entries, stage_sets):
    """A surface's listing as the plan sizes it (`shard_load`): for each entry in the tool's
    order its file's stage-one set and whether the tool lists it twice, None for a dropped
    later copy (shard `i` of `n` holds positions `i`, `i + n`, ...)."""
    _, dropped = kept_entries(entries)
    doubled, gone = twins(entries), set(dropped)
    return [None if index in gone else
            (tuple(stage_sets.get(m.get("file"), ())), mutant_key(m) in doubled)
            for index, m in enumerate(entries)]


def rest_refusal(repo, files, tree=None):
    """#1187: the `rest` files among a diff's, each to its set and its stage one; a file whose
    set is empty refused (`no_test_set`) before any shard is planned."""
    import affected_tests
    probed = probe_files(repo)
    rest = [f for f in files if probed.get(f) == PROBE_REST]
    if not rest:
        return {}, {}
    tree = tree or affected_tests.Tree(repo)
    # A file of a module directory, or a crate-root file a directory of `src/` shares its
    # name with: its module's direct set (#685). A crate-private top module's file: the
    # binaries of the modules calling it (`selection`). Any other crate-root file is no
    # module the tests' graph keys by: its set is the binaries naming it, its row or one of
    # its items, read by stage one over every binary.
    private = crate_private(tree)
    nested = [f for f in rest if module_of(f) in tree.modules or module_of(f) in private]
    every = sorted(set(tree.texts) - affected_tests.APART - COST_CHECKS)
    chosen = {**selection(nested, repo, tree), **{f: every for f in rest if f not in nested}}
    # Run in a probe alone, so with the `impl` reach (#1780).
    stage_sets = stage_one(chosen, repo, tree, {f: PROBE_REST for f in rest}, impls=True)
    sets = {f: (s if f in nested else stage_sets[f]) for f, s in chosen.items()}
    no_test_set(rest, sets)
    return sets, stage_sets


def plural(count, word):
    """`count` and `word`, an `s` after it unless the count is one."""
    return f"{count} {word}{'' if count == 1 else 's'}"


def planned_mutants(the_plan):
    """A probe's mutants a surface as its plan listed them (#1183): the plan's
    `probe_mutants`, else a probe of a diff's `probe_base.mutants`; None for a plan
    without them."""
    listed = the_plan.get("probe_mutants")
    if listed is None:
        listed = (the_plan.get("probe_base") or {}).get("mutants")
    return listed


def runner_minutes_text(cost, tick="", stop=True):
    """A probe's runner minutes in words, for its plan and its score: what the bound charges
    the shards kept (each surface's measured minutes a shard and a mutant with the margin
    over them and the runs they were measured in, or its job's limit where no shard of it
    was measured; each run whose measure of a surface is not read for its opt-level, #1183),
    the bound and why, the shards planned when the bound cut them, and the
    most the shards kept can cost by their job limits. A plan written before the budget
    (no `budgeted`) keeps its words: its shards at their job limits."""
    reason = f" ({cost['bound_reason']})" if cost.get("bound_reason") else ""
    stops = f", each stopping itself at {cost['deadline_minutes']}" if stop else ""
    if "budgeted" not in cost:
        return (f"Runner minutes: at most {cost['at_most']} ({cost['shards']} shards of a "
                f"{cost['job_minutes']}-minute job{stops}), the bound {cost['bound']}{reason}.")
    over, under = cost["margin"]
    parts = [f"{tick}{surface}{tick} {measure['fixed']:g} minutes a shard and "
             f"{measure['per_mutant']:g} a mutant, times {over}/{under} (the mean of "
             f"{plural(measure['shards'], 'shard')} measured, "
             f"{plural(len(measure['runs']), 'run')} {', '.join(measure['runs'])})"
             for surface, measure in cost["measured"].items()]
    parts += [f"{tick}{surface}{tick} its job's {cost['job_minutes']} minutes a shard (no "
              f"shard of it measured)" for surface in cost["unmeasured"]]
    parts += [f"{tick}{surface}{tick}'s "
              + ", ".join(f"run {o['run']} at opt-level {o['test_opt_level']}" for o in out)
              + f" not read (its shards run their tests at opt-level "
              f"{surface_test_opt_level(surface)})"
              for surface, out in (cost.get("other_level") or {}).items()]
    shards = plural(cost["shards"], "shard")
    if cost["shards"] != cost["planned_shards"]:
        shards = (f"{cost['shards']} of the {cost['planned_shards']} shards planned, which "
                  f"are budgeted {cost['planned_budget']}")
    return (f"Runner minutes: budgeted {cost['budgeted']} of the bound {cost['bound']}{reason} "
            f"for {shards}" + (f": {'; '.join(parts)}" if parts else "")
            + f"; at most {cost['at_most']} by the {cost['job_minutes']}-minute job "
            f"limits{stops}.")


def probe_shard_line(the_plan):
    """The plan's line on a probe's shards: each surface's mutants (the diff's or the
    file's) and its shards, the most a shard holds, the probe's runner minutes against its
    bound, and what the bound left out."""
    shards = Counter(entry["surface"] for entry in the_plan["matrix"])
    most = Counter()
    for entry in the_plan["matrix"]:
        most[entry["surface"]] = max(most[entry["surface"]], entry.get("mutants", 0))
    whose = "the diff's" if the_plan.get("probe_base") else "the file's"
    parts = [f"{surface} {plural(count, 'mutant')}, {plural(shards[surface], 'shard')}"
             + (f" of at most {most[surface]}" if shards[surface] else "")
             for surface, count in (planned_mutants(the_plan) or {}).items()]
    line = (f"Shards of the probe (of {whose} mutants, each cut so its stage one ends within "
            f"{PROBE_JOB_TIMEOUT_MINUTES * PROBE_STAGE_ONE_SHARE[0] // PROBE_STAGE_ONE_SHARE[1]} "
            f"minutes of its job by the worst recorded stage-one costs, its confirmations in "
            f"the time left before its {PROBE_SHARD_DEADLINE_MINUTES}-minute stop): "
            + ("; ".join(parts) or "none") + ".")
    for surface, count in (the_plan.get("probe_duplicates_dropped") or {}).items():
        line += (f" Dropped: {plural(count, 'mutant')} of {surface} the tool lists twice (one "
                 f"source under two module paths), each judged once.")
    cost = the_plan.get("probe_runner_minutes")
    if cost:
        line += " " + runner_minutes_text(cost, stop=False)
    only = the_plan.get("probe_only_shards")
    if only:
        line += (f" Only the shards the dispatch names run (probe_shards): "
                 f"{', '.join(only['named'])}.")
        for surface, out in only["not_named"].items():
            line += (f" Not named, another dispatch's: {plural(out['mutants'], 'mutant')} of "
                     f"{surface} (shards {', '.join(out['shards'])}).")
    for surface, out in (the_plan.get("probe_left_out") or {}).items():
        line += (f" Left out by the bound, not judged: {plural(out['mutants'], 'mutant')} of "
                 f"{surface} (shards {', '.join(out['shards'])}).")
    if the_plan.get("probe_left_out") and the_plan.get("probe_base"):
        hours = whole_plan_hours(cost)
        line += (f" The dispatch that runs them alone: `{left_out_dispatch(the_plan)}`"
                 + (f" (or the whole plan in one run: probe_runner_hours={hours})" if hours
                    else "") + ".")
    elif the_plan.get("probe_left_out"):
        line += " " + whole_file_words(the_plan)
    return line


def whole_plan_hours(cost):
    """The `probe_runner_hours` that hold every shard a probe planned, from its plan's runner
    minutes (`planned_budget`); None for a plan that says no budget, and where the hours pass
    the most the input allows (PROBE_RUNNER_HOURS_MOST)."""
    budget = (cost or {}).get("planned_budget")
    if budget is None:
        return None
    hours = max(math.ceil(budget / 60), PROBE_RUNNER_MINUTES // 60)
    return hours if hours <= PROBE_RUNNER_HOURS_MOST else None


def probe_dispatch(held, line=None):
    """A probe's own dispatch again, less the input that says how much of it runs: the same
    head and the same diff by their commits (the head measured and the diff's merge base, so
    neither moves with a branch), or the same file at its commit. `held` a plan or a score
    (its `commit`, its `probe_base` or `probe`); `line` the ref the workflow is dispatched
    on, the run's own (`GITHUB_REF_NAME`) when not given, `main` outside a run."""
    line = line or os.environ.get("GITHUB_REF_NAME") or "main"
    diff = held.get("probe_base")
    which = (f"-f probe_base={diff['merge_base']} -f probe_head={held['commit']}" if diff
             else f"-f commit={held['commit']} -f probe_file={held['probe']}")
    return f"gh workflow run nightly.yml --ref {line} -f mode=incremental {which}"


def left_out_dispatch(held, line=None):
    """The dispatch that runs alone the shards a diff probe's bound left out, for its plan's
    line and its score's: the probe's own dispatch (`probe_dispatch`) and `probe_shards`
    naming each shard left out (`held`'s `probe_left_out`)."""
    labels = [shard_label(surface, shard)
              for surface, out in (held.get("probe_left_out") or {}).items()
              for shard in out["shards"]]
    return f"{probe_dispatch(held, line)} -f probe_shards={','.join(labels)}"


def whole_file_words(held):
    """What a probe of a file says where its bound left shards out, in its plan's line and
    its score's: the dispatch that runs the file whole, under the `probe_runner_hours` that
    hold every shard planned (`whole_plan_hours`), or that no hours the input allows do. A
    file is judged by its floor, a figure of all its mutants, so its shards are never run in
    parts: `probe_shards` is a diff's input."""
    hours = whole_plan_hours(held.get("probe_runner_minutes"))
    if hours is None:
        return (f"A probe of a file runs whole, and no probe_runner_hours the input allows "
                f"({PROBE_RUNNER_HOURS_MOST} at most) holds this one.")
    return (f"A probe of a file runs whole: the dispatch that holds it is "
            f"`{probe_dispatch(held)} -f probe_runner_hours={hours}`.")


def probe_diff_step(args):
    """The pin job's read of a probe's diff (#705): a diff that changes no file a probe
    measures (#1187) says so and skips every later step (`skip=true`), so the run ends green unbuilt.
    The plan's refusals of the dispatch come first, so a refused dispatch is never a skip."""
    if (getattr(args, "probe", None) or "").strip():
        raise SystemExit("a probe measures one file or one diff: dispatch probe_file or "
                         "probe_base, not both")
    if getattr(args, "mode", "incremental") == "complete":
        raise SystemExit("a probe of a diff measures its diff: dispatch it with the "
                         "incremental mode")
    found = probe_diff(args.repo, args.base, args.commit)
    rest_refusal(args.repo, found["files"])
    text = probe_diff_text(found)
    skip = not found["files"]
    print(text)
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            output.write(f"skip={'true' if skip else 'false'}\n")
    if skip and os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            summary.write(f"## Mutation probe (#705)\n\n{text}\n")
    return 0


# The dispatch inputs a run of the fuzz alone (`fuzz_only`) reads; every other input names work
# it does not do (a mutant run's mode, the bench, a surface, a probe), so the run refuses it set
# to anything but its default: off, empty, or the incremental mode (the timed fuzz left the speed
# guards on 2026-12-19).
FUZZ_ALONE_READS = ("commit", "fuzz_only", "heavy_max_parallel")
FUZZ_ALONE_DEFAULTS = {"mode": "incremental"}


def fuzz_alone(args):
    """The pin job's step of a run of the timed fuzz alone: every target of the fuzz job, its
    budget each, and nothing else of the workflow. It refuses a dispatch whose inputs
    (`toJSON(inputs)`) also name another run's work, and writes the fuzz stage's slots
    (`max_parallel_fuzz`, the window's figure or the `heavy_max_parallel` input, as a night's
    fuzz stage with no tail reads it)."""
    inputs = json.loads(args.inputs)
    if not isinstance(inputs, dict):
        raise SystemExit(f"fuzz-alone: the inputs are no object: {args.inputs!r}")
    named = sorted(name for name, value in inputs.items()
                   if name not in FUZZ_ALONE_READS
                   and value not in (None, "", False, "false", FUZZ_ALONE_DEFAULTS.get(name, "")))
    if named:
        raise SystemExit(f"a run of the fuzz alone (fuzz_only) runs the fuzz targets and nothing "
                         f"else: dispatch it without {', '.join(named)}")
    at = getattr(args, "at", None) or datetime.now(timezone.utc)
    slots, why = heavy_max_parallel(at, inputs.get("heavy_max_parallel"))
    text = (f"A run of the fuzz alone at `{args.commit}`: every fuzz target, its budget each, "
            f"{slots} at once ({why}); no mutant, no bench and no full set runs.")
    print(text)
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            output.write(f"max_parallel_fuzz={slots}\n")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            summary.write(f"## The fuzz alone\n\n{text}\n")
    return 0


# The kinds of file libFuzzer writes for an input that failed, by the head of its name: the four
# the speed guards' fuzz step counted and the filing step of the nightly's fuzz job reads.
FUZZ_FAILING_KINDS = ("crash-", "oom-", "timeout-", "leak-")
# A summary line names at most this many files of another kind; the rest are counted.
FUZZ_OTHER_FILES_NAMED = 3


def fuzz_verdict(status, written, runs, others=()):
    """The verdict of one fuzz target's timed run, the rule the speed guards' fuzz job held before
    the timed fuzz left them: the target passes only when libFuzzer exited 0 and wrote no failing
    input; a status that is not 0 fails it with an input written or without one (a run that did
    not finish its budget). `written` counts the files of the four failing kinds
    (FUZZ_FAILING_KINDS); `others` holds the names of the files of any other kind (a unit slower
    than libFuzzer's report bound, `slow-unit-`), which the line names and which do not move the
    verdict. Returns whether it passed and the target's summary line, which says which of the
    three it was; `runs` is the count of the last stat line the log's filter printed, or None."""
    head = f"{runs if runs is not None else 'no'} runs"
    tail = ""
    if others:
        named = ", ".join(f"`{name}`" for name in others[:FUZZ_OTHER_FILES_NAMED])
        more = len(others) - FUZZ_OTHER_FILES_NAMED
        tail = (f"; {len(others)} file{'' if len(others) == 1 else 's'} of another kind, no "
                f"failing input: {named}{f' and {more} more' if more > 0 else ''}")
    if status == 0 and written == 0:
        return True, f"{head}, ended clean{tail}"
    if written:
        return False, (f"{head}, did not end clean: libFuzzer exited {status} and wrote "
                       f"{written} failing input{'' if written == 1 else 's'}{tail}")
    return False, (f"{head}, did not end clean: libFuzzer exited {status} and wrote no failing "
                   f"input, so the target did not run its budget{tail}")


def fuzz_verdict_step(args):
    """The fuzz job's last line of its fuzz step: reads the names of the files libFuzzer wrote
    under the artifact directory (their names alone, never their bytes), counts those of the four
    failing kinds and names the others, reads the runs from the filtered stats, writes the
    target's line to the run's summary and exits 1 on a failure."""
    artifacts = Path(args.artifacts)
    names = sorted(path.name for path in artifacts.rglob("*") if path.is_file()) \
        if artifacts.is_dir() else []
    written = sum(1 for name in names if name.startswith(FUZZ_FAILING_KINDS))
    others = [name for name in names if not name.startswith(FUZZ_FAILING_KINDS)]
    stats = Path(args.stats)
    counts = re.findall(r"^#([0-9]+)", stats.read_text(errors="replace"), flags=re.MULTILINE) \
        if stats.is_file() else []
    passed, line = fuzz_verdict(args.status, written, int(counts[-1]) if counts else None, others)
    line = f"{args.target}: {line}"
    print(line)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            summary.write(f"{line}\n")
    if not passed:
        print(f"::error::{line}")
        return 1
    return 0


def plan(args):
    """The night's plan: the files to mutate, their shards, the base it carries from.

    Refuses (`SystemExit`) a dispatch whose inputs do not go together (a probe of a file
    with a probe of a diff, a probe or one surface under the wrong mode, `probe_runner_hours`
    without a probe, `probe_shards` without a probe of a diff), a probe's file that is no
    measured file, a diff's base that names no commit, a `rest` file no test reaches
    (`no_test_set`), a bound that is no figure the input allows (`probe_runner_bound`), a
    `probe_shards` that names no shard of the plan (`named_shards`), and a probe whose money
    groups do not fit its bound or whose bound holds no shard (`probe_cut`), and a complete
    run whose longest estimated shard passes SHARD_BOUND_MINUTES (`refuse_shard_past_bound`),
    beside the refusals of the measurement it plans from (`derived_shards`, `shards_within`)."""
    repo, commit = args.repo, args.commit
    probe = getattr(args, "probe", None) or None
    probe_base = getattr(args, "probe_base", None) or None
    if probe is not None and probe_base is not None:
        raise SystemExit("a probe measures one file or one diff: dispatch probe_file or "
                         "probe_base, not both")
    hours = (getattr(args, "probe_runner_hours", None) or "").strip()
    if hours and probe is None and probe_base is None:
        raise SystemExit("probe_runner_hours bounds a probe alone: dispatch it with "
                         "probe_file or probe_base")
    only = (getattr(args, "probe_shards", None) or "").strip()
    if only and probe_base is None:
        # A diff's rule is a mutant's (red on each one missed), so its shards add up across
        # runs. A file's is its floor, a figure of all its mutants, which no part of its
        # shards can judge: a probe of a file runs whole.
        raise SystemExit("probe_shards names the shards of a probe of a diff: dispatch it "
                         "with probe_base"
                         + ("" if probe is None else " (a probe of a file is judged by the "
                            "file's floor, which a part of its shards cannot judge: it runs "
                            "whole, under probe_runner_hours where its bound cuts it)"))
    # One surface of the complete run alone (the dispatch's `surface` input): its files,
    # its derived shards, judged by the score job against their floors and recorded
    # nowhere, since a record holds every measured file and a night carries from it.
    alone = (getattr(args, "surface", None) or "").strip() or None
    if alone is not None:
        if alone not in SURFACES:
            raise SystemExit(f"the surface `{alone}` is none of the measured surfaces: "
                             f"{', '.join(SURFACES)}")
        if probe is not None or probe_base is not None:
            raise SystemExit("one surface alone is no probe: dispatch surface or a probe "
                             "input, not both")
        if args.mode != "complete":
            raise SystemExit("one surface alone is a surface of the complete run: dispatch "
                             "it with the complete mode")
    base_record = None
    if args.base_record is not None and (args.base_record / "record.json").exists():
        base_record = json.loads((args.base_record / "record.json").read_text())
    measured = measured_files(repo)
    result = {"schema_version": 1, "commit": commit, "requested_mode": args.mode,
              "base": None, "why_complete": None, "changed": [], "reach": {},
              "measured": measured, "lockfile": "generate",
              "callee_rule": CALLEE_RULE, "callee_added": []}
    why = None
    if probe is not None:
        # The probe (#705): one measured file in shards by its mutants (#1183), the reach
        # rule and the record unread, its lockfile resolved here; the score judges the
        # shards and writes no record.
        if args.mode == "complete":
            raise SystemExit("a probe measures one file: dispatch it with the incremental mode")
        if probe not in measured:
            raise SystemExit(f"the probe's file is no measured file: {probe}")
        base_record = None
        result["probe"] = probe
        files = {probe}
    elif probe_base is not None:
        # The probe of a diff (#705): the files a probe measures (#1187) the diff changes, each shard listing
        # only the mutants on its lines; the reach rule and the record unread, as a probe's.
        if args.mode == "complete":
            raise SystemExit("a probe of a diff measures its diff: dispatch it with the "
                             "incremental mode")
        base_record = None
        found = probe_diff(repo, probe_base, commit, probe_files(repo))
        diff_path = Path(args.output).parent / PROBE_DIFF
        diff_path.parent.mkdir(parents=True, exist_ok=True)
        diff_path.write_bytes(found["diff"].encode())
        result["probe"] = None
        result["probe_base"] = {**{k: found[k] for k in ("ref", "base_commit", "merge_base",
                                                          "src_files", "files")},
                                # #514: the files of a diff whose lines are all test-only.
                                **({"test_only": found["test_only"]} if found["test_only"]
                                   else {}),
                                "diff": PROBE_DIFF,
                                "diff_sha256": hashlib.sha256(found["diff"].encode()).hexdigest()}
        files = set(found["files"])
    elif args.mode == "complete":
        why = "dispatched complete (a release that moves the minor version, or by hand)"
        if alone is not None:
            why += f", the {alone} surface alone"
    elif base_record is None:
        why = "no record of a complete run on the line to carry from"
    else:
        base = base_record["complete_run"]
        result["base"] = {"run_id": base["run_id"], "commit": base["commit"],
                          "record_run_id": base_record["runs"][-1]["run_id"]}
        held = subprocess.run(["git", "merge-base", "--is-ancestor", base["commit"], commit],
                              cwd=repo, check=False)
        if held.returncode != 0:
            why = f"the complete run's commit {base['commit']} is not an ancestor of {commit}"
        else:
            changed = git(repo, "diff", "--name-only", "--no-renames",
                          f"{base['commit']}..{commit}").split()
            result["changed"] = changed
            base_mutants = assembled_at(repo, base["commit"])
            base_rows = base_rows_text(repo, base["commit"])
            def base_text(path, at=base["commit"]):
                shown = subprocess.run(["git", "show", f"{at}:{path}"], cwd=repo, text=True,
                                       capture_output=True, check=False)
                return shown.stdout if shown.returncode == 0 else None

            everything, reasons, files = reach(changed, repo, base_mutants, base_rows=base_rows,
                                               base_text=base_text)
            result["reach"] = reasons
            if everything:
                why = f"{everything} changed: {reasons[everything]['why']}"
            elif CALLEE_RULE:
                # The keeper's count (#666 second fold): the files the callee rule
                # reached that no other rule did.
                without = reach(changed, repo, base_mutants, base_rows=base_rows, callee=False,
                                base_text=base_text)[2]
                result["callee_added"] = sorted(files - without)
    if probe is not None or probe_base is not None:
        result["mode"] = PROBE_MODE
    elif why:
        result.update(mode="complete", why_complete=why, callee_added=[])
        files = {f for f, s in measured.items() if alone in (None, s)}
        if alone is not None:
            result["surface"] = alone
    else:
        result.update(mode="incremental", lockfile="carry")
    by_surface = {}
    for file in sorted(files):
        by_surface.setdefault(measured.get(file, PROBE_REST), []).append(file)
    result["files"] = by_surface
    # #685: each measured file's targets, and each surface's union over tonight's files.
    import affected_tests
    tree = affected_tests.Tree(repo)
    chosen = selection(measured, repo, tree)
    # #1187: a probe's `rest` files, their sets and stage one beside the measured files'.
    rest_chosen, rest_stages = rest_refusal(repo, by_surface.get(PROBE_REST, []), tree)
    chosen = {**chosen, **rest_chosen}
    result["selection"] = chosen
    # #705: each file's stage one, the reaching rows of its set; stage two is the shard's set.
    result["confirmation"] = CONFIRMATION_STAGES
    probing = probe is not None or probe_base is not None
    result["stage_one"] = {**stage_one({f: s for f, s in chosen.items() if f in measured},
                                       repo, tree, measured, impls=probing), **rest_stages}
    capped_surfaces = set()
    if probing:
        # #1639: a probe's stage one of a file past the bound is `--lib` and its own rows,
        # or the rows writing its names most often where none names it (#1780), the
        # bound's count of them at most.
        result["stage_one"], capped = capped_stage_one(result["stage_one"], tree, files, repo)
        if capped:
            result["stage_one_capped"] = capped
            capped_surfaces = {measured.get(f, PROBE_REST) for f in capped}
    result["surface_tests"] = {s: shard_tests(chosen, f) for s, f in by_surface.items()}
    result["lib_only"] = sorted(f for f in measured if not chosen[f])
    # #705's six-hour finding: a complete run's counts from the measured minutes in the tree.
    derived = derived_shards(repo) if result["mode"] == "complete" else None
    result["derived_shards"] = derived
    probe_mutants = probe_slots_by = probe_measured = None
    if probe is not None or probe_base is not None:
        # Each surface's mutants (on the diff, or the file's), listed as its shards list
        # them, a mutant the tool lists twice counted once (`kept_entries`); each surface takes
        # as many shards as keep each one's stage one inside its share of the job
        # (`probe_count`), a probe of a file as a probe of a diff (#1183).
        entries = {s: probe_entries(repo, s, f, result["surface_tests"][s],
                                    diff_path if probe_base is not None else None)
                   for s, f in by_surface.items()}
        probe_mutants = {s: len(kept_entries(e)[0]) for s, e in entries.items()}
        dropped = {s: len(kept_entries(e)[1]) for s, e in entries.items()
                   if kept_entries(e)[1]}
        probe_slots_by = {s: probe_slots(e, result["stage_one"]) for s, e in entries.items()}
        # #514: where a surface's mutants span two stage-one sets or more, each listed
        # mutant's shard, so a shard runs one set's pass; the runner takes its own by it.
        assigned = {s: probe_assignment(s, slots, s in capped_surfaces)[1]
                    for s, slots in probe_slots_by.items()}
        result["probe_shard_of"] = {s: {"names": [m["name"] for m in entries[s]],
                                        "shards": shard_of}
                                    for s, shard_of in assigned.items() if shard_of is not None}
        # What the runner bound charges each surface's shards: the measures kept beside this
        # script, the dispatched commit's whatever head is probed.
        probe_measured = probe_measures()
        probe_other_level = probe_measures_left_out()
        result["probe_mutants"] = probe_mutants
        if dropped:
            result["probe_duplicates_dropped"] = dropped
        if probe_base is not None:
            result["probe_base"]["mutants"] = probe_mutants
    result["matrix"] = shard_matrix(by_surface, result["mode"],
                                    base_record["files"] if base_record else None,
                                    {s: len(t) for s, t in result["surface_tests"].items()},
                                    derived, probe_mutants, None, probe_slots_by,
                                    probe_measured, capped_surfaces)
    if result["mode"] == "complete":
        refuse_shard_past_bound(result["matrix"])
    if probe_mutants is not None:
        # #1183: the probe's cost said before any shard starts, and bounded: past
        # PROBE_RUNNER_MINUTES of budgeted minutes its matrix keeps every shard of the money
        # groups and a share of each other surface's, and names every mutant it leaves out,
        # by the tool's own listing (a dropped duplicate none).
        planned = len(result["matrix"])
        planned_budget = sum(shard_budget(row) for row in result["matrix"])
        surfaces = list(dict.fromkeys(row["surface"] for row in result["matrix"]))
        names = {s: [None if probe_slots_by[s][i] is None else m["name"]
                     for i, m in enumerate(e)] for s, e in entries.items()}
        bound, bound_reason = probe_runner_bound(hours)
        if only:
            # The shards this dispatch names and no other (the ones an earlier run's bound
            # left out): the plan is the same diff's, so a shard's name is that run's.
            result["matrix"], others = named_shards(result["matrix"], only)
            result["probe_only_shards"] = {"named": [row["label"] for row in result["matrix"]],
                                           "not_named": others}
        result["matrix"], result["probe_left_out"] = probe_cut(
            result["matrix"], names, bound, in_parts=probe_base is not None,
            shard_of={s: v["shards"] for s, v in result["probe_shard_of"].items()})
        result["probe_runner_minutes"] = {
            "job_minutes": PROBE_JOB_TIMEOUT_MINUTES,
            "deadline_minutes": PROBE_SHARD_DEADLINE_MINUTES,
            "planned_shards": planned, "shards": len(result["matrix"]),
            # What the bound charges the shards kept and the shards planned, and the most
            # the shards kept can cost, each at its job's limit.
            "budgeted": sum(shard_budget(row) for row in result["matrix"]),
            "planned_budget": planned_budget,
            "at_most": len(result["matrix"]) * PROBE_JOB_TIMEOUT_MINUTES,
            "stage_one_minutes": PROBE_JOB_TIMEOUT_MINUTES * PROBE_STAGE_ONE_SHARE[0]
            // PROBE_STAGE_ONE_SHARE[1],
            "bound": bound, "bound_reason": bound_reason,
            "margin": list(PROBE_BUDGET_MARGIN),
            "measured": {s: probe_measured[s] for s in surfaces if s in probe_measured},
            "unmeasured": [s for s in surfaces if s not in probe_measured],
            # #1183: the measures of a surface not read for their opt-level, by their runs.
            "other_level": {s: probe_other_level[s] for s in surfaces
                            if s in probe_other_level}}
    result["shards"] = len(result["matrix"])
    at = getattr(args, "at", None) or datetime.now(timezone.utc)
    result["max_parallel"], result["max_parallel_reason"] = heavy_max_parallel(
        at, getattr(args, "max_parallel", None))
    if result["mode"] == PROBE_MODE and result["max_parallel"] > PROBE_MAX_PARALLEL:
        # #1183: a probe's shard jobs run at most PROBE_MAX_PARALLEL at once.
        result["max_parallel"] = PROBE_MAX_PARALLEL
        result["max_parallel_reason"] += (f"; a probe's shards at most {PROBE_MAX_PARALLEL} "
                                          f"at once (#1183)")
    # #791's tail: the waves projected past this crate's window run at the shared figure
    # after it.
    # A derived count's shards are projected by their own estimates, which read the newest
    # measurement; a record's minutes of other counts would not name them (#705).
    recorded = (recorded_shard_minutes(repo) if result["mode"] == "complete" and not derived
                else ("the measured shard minutes in docs/census", {}) if derived
                else (None, {}))
    window, tail, result["max_parallel"], result["max_parallel_reason"] = split_tail(
        result["matrix"], at, result["max_parallel"], result["max_parallel_reason"],
        getattr(args, "max_parallel", None), recorded)
    result["matrix_window"], result["matrix_tail"] = window, tail
    result["shards_tail"], result["max_parallel_tail"] = len(tail), SHARED_PARALLEL
    # A window's figure under the shared one (a dispatch input of 6) holds the tail too:
    # twenty was six until 2026-12-02, and no input was under it.
    result["max_parallel_tail"] = min(result["max_parallel_tail"], result["max_parallel"])
    # The fuzz stage starts after the last shard: the tail's figure when there is one.
    result["max_parallel_fuzz"] = (result["max_parallel_tail"] if tail
                                   else result["max_parallel"])
    result["carried"] = ([] if probe is not None or probe_base is not None or alone is not None
                         else sorted(set(measured) - files))
    write_json(args.output, result)
    print(json.dumps({k: result[k] for k in ("mode", "why_complete", "base", "files", "matrix",
                                              "shards", "max_parallel",
                                              "max_parallel_reason", "shards_tail",
                                              "max_parallel_tail", "max_parallel_fuzz")},
                     indent=2))
    print(f"{sum(map(len, by_surface.values()))} files measured tonight, "
          f"{len(result['carried'])} carried")
    print(selection_line(result))
    print(stage_line(result))
    print(callee_line(result))
    if probe_base is not None:
        print(probe_diff_text(result["probe_base"]))
    if probe_mutants is not None:
        print(probe_shard_line(result))
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            output.write(f"mode={result['mode']}\n")
            output.write(f"shards={result['shards']}\n")
            output.write(f"max_parallel={result['max_parallel']}\n")
            output.write(f"max_parallel_reason={result['max_parallel_reason']}\n")
            output.write(f"shards_tail={result['shards_tail']}\n")
            output.write(f"max_parallel_tail={result['max_parallel_tail']}\n")
            output.write(f"max_parallel_fuzz={result['max_parallel_fuzz']}\n")
            output.write(f"lockfile={result['lockfile']}\n")
            # The mutants job's matrix is the window's waves, the tail job's the rest;
            # plan.json's `matrix` stays every shard, the score's planned set.
            output.write(f"matrix={json.dumps(result['matrix_window'], separators=(',', ':'))}\n")
            output.write(f"matrix_tail={json.dumps(result['matrix_tail'], separators=(',', ':'))}\n")
    return 0


def selection_line(the_plan):
    """The plan's line on the targets (#685): each surface's union, the per-file sizes, and
    the files the reach rule names no target for (`--lib` alone)."""
    sizes = sorted(len(the_plan["selection"][f]) for f in the_plan["measured"])
    unions = ", ".join(f"{s} {len(t)}" for s, t in the_plan["surface_tests"].items())
    lone = ", ".join(f"`{f}`" for f in the_plan["lib_only"]) or "none"
    median = sizes[len(sizes) // 2] if sizes else 0
    return (f"Targets per measured file (#685): {sizes[0] if sizes else 0} to "
            f"{sizes[-1] if sizes else 0}, median {median}; tonight's unions: "
            f"{unions or 'none'}; --lib alone: {lone}.")


def stage_line(the_plan):
    """The plan's line on #705's stage one: its sizes per measured file against the sets."""
    sizes = sorted(len(the_plan["stage_one"][f]) for f in the_plan["measured"])
    # #514: a surface whose shards the plan assigns runs one set's pass a shard.
    assigned = the_plan.get("probe_shard_of") or {}
    groups = {s: 1 if s in assigned else len({tuple(the_plan["stage_one"][f]) for f in files})
              for s, files in the_plan["files"].items()}
    passes = ", ".join(f"{s} {n}" for s, n in groups.items())
    median = sizes[len(sizes) // 2] if sizes else 0
    capped = the_plan.get("stage_one_capped") or {}
    return (f"Stage one per measured file (#705): {sizes[0] if sizes else 0} to "
            f"{sizes[-1] if sizes else 0} reaching rows beside --lib, median {median}; "
            f"stage-one passes a shard tonight: {passes or 'none'}; stage two the shard's set."
            + (f" A probed file past {PROBE_STAGE_ONE_ROWS_MOST} reaching rows runs --lib and "
               f"the rows that name it in stage one (where none does, those writing its names "
               f"most often, #1780), {PROBE_STAGE_ONE_ROWS_MOST} of them at most, every "
               f"survivor on the whole set (#1639): "
               + ", ".join(f"`{f}` {c['reaching']} to {c['stage_one']}"
                           for f, c in sorted(capped.items())) + "." if capped else ""))


def stage_text(result):
    """The scoreboard's line on #705: which stage caught how many."""
    if result.get("confirmation") != "two stages":
        return None
    by = Counter(row["stage"] for row in result.get("stage_kills", []))
    return (f"Confirmation (#705): two stages; stage one caught {by['one']}, stage two "
            f"{by['two']}, the lone re-runs {by['rerun']}; a survivor is one of the whole "
            f"set ({STAGE_METHOD}).")


def callee_line(the_plan):
    """The scoreboard's line: how many files the callee rule added tonight, and which."""
    added = the_plan.get("callee_added", [])
    mode = (f"complete: the {the_plan['surface']} surface alone" if the_plan.get("surface")
            else "complete: every file measured" if the_plan["mode"] == "complete"
            else (f"a probe of the diff against {the_plan['probe_base']['ref']}"
                  if the_plan.get("probe_base") else f"a probe of `{the_plan['probe']}` alone")
            if the_plan["mode"] == PROBE_MODE
            else the_plan["mode"])
    count = f"added {len(added)} file{'' if len(added) == 1 else 's'} tonight ({mode})"
    names = (": " + ", ".join(f"`{file}`" for file in added)) if added else ""
    if not the_plan.get("callee_rule", True):
        return f"The callee rule is off (`CALLEE_RULE`): it {count}{names}."
    return f"The callee rule {count}{names}."


def judge(counts, floor):
    # The record's own denominator (#781: without the timeouts under the lone re-run).
    viable = counts["viable"]
    return viable > 0 and 100 * counts["caught"] >= floor * viable


def floor_of(file, floors):
    return floors.get(file, {}).get("percent", GATE_FLOOR), floors.get(file, {}).get("issue")


def merge(night, the_plan, base_record, floors, run_id):
    """The night's rows over the record it carries from: (rows, findings, errors, record)."""
    commit = the_plan["commit"]
    measured = the_plan["measured"]
    rows, findings, errors = [], [], []
    tonight = {row["file"]: row for row in night["files"]}
    base_files = (base_record or {}).get("files", {}) if the_plan["mode"] == "incremental" else {}
    record_files = {}
    for file in sorted(set(measured) | set(tonight)):
        if file not in measured and tonight[file]["generated"] == 0:
            continue  # a test-only module a complete run's glob lists: no row, no figure
        if file in tonight:
            row = dict(tonight[file], provenance="night", run_id=run_id, commit=commit)
        elif file in base_files:
            carried = base_files[file]
            floor, issue = floor_of(file, floors)
            counts = {k: carried[k] for k in ("generated", *OUTCOMES.values(), "viable")}
            passed = judge(counts, floor) if counts["viable"] else None
            if carried.get("no_viable") or counts["generated"] == 0:
                passed = None
            if carried.get("unjudged"):
                passed = False if file in floors else None
            row = {"file": file, **counts, "score_percent": carried["score_percent"],
                   "floor_percent": floor, "issue": issue, "passed": passed,
                   "scope_complete": True, "no_viable": carried.get("no_viable", False),
                   **({"unjudged": True} if carried.get("unjudged") else {}),
                   "provenance": "carried", "run_id": carried["run_id"],
                   "commit": carried["commit"]}
            if passed is False and not carried.get("unjudged"):
                findings.append(f"{file}: carried {carried['score_percent']:.2f}% below its "
                                f"{floor}% floor, measured by run {carried['run_id']} at "
                                f"{carried['commit']} (a finding, not a failure of the night)")
        else:
            errors.append(f"{file}: measured, but neither tonight's nor the record's")
            continue
        rows.append(row)
        record_files[file] = {
            "surface": measured.get(file), **{k: row[k] for k in (
                "generated", *OUTCOMES.values(), "viable", "score_percent", "no_viable",
                "provenance", "run_id", "commit")},
            **({"unjudged": True} if row.get("unjudged") else {})}
    by_file = {row["file"]: row for row in rows}
    for file in floors:
        row = by_file.get(file)
        if row is None or row["generated"] == 0 or row["viable"] == 0:
            errors.append(f"floor has no measured file: {file}")
    run = {"run_id": run_id, "commit": commit, "mode": the_plan["mode"],
           "files": len(tonight), "callee_added": len(the_plan.get("callee_added", []))}
    # #791: the slots the run held and why, so the record says "at fourteen".
    if "max_parallel" in the_plan:
        run["max_parallel"] = the_plan["max_parallel"]
        run["max_parallel_reason"] = the_plan.get("max_parallel_reason")
    if the_plan.get("shards_tail"):
        run["shards_tail"] = the_plan["shards_tail"]
        run["max_parallel_tail"] = the_plan["max_parallel_tail"]
    if the_plan["mode"] == "complete":
        complete_run, runs = {"run_id": run_id, "commit": commit}, [run]
    else:
        complete_run = base_record["complete_run"]
        runs = base_record["runs"] + [run]
    record = {"schema_version": 1, "complete_run": complete_run, "runs": runs,
              "commit": commit, "files": record_files}
    return rows, findings, errors, record


def provenance(row):
    if row.get("provenance") == "carried":
        return f"carried: run {row['run_id']} at `{row['commit'][:8]}`"
    return "night" if row.get("provenance") else ""


def newest_record(listing, line, commit, fetch, is_ancestor):
    """The newest unexpired record of the line whose run measured an ancestor of `commit`."""
    candidates = sorted((a for a in listing if a["name"] == RECORD_ARTIFACT and not a["expired"]
                         and a.get("workflow_run", {}).get("head_branch") == line),
                        key=lambda a: a["created_at"], reverse=True)
    for artifact in candidates:
        files = fetch(artifact)
        record = json.loads(files["record.json"])
        if is_ancestor(record["commit"], commit) and is_ancestor(
                record["complete_run"]["commit"], commit):
            return artifact, files
    return None, None


def latest_record(args):
    """Download the newest record the night can carry from (the artifact store, no commit)."""
    repository = os.environ.get("GITHUB_REPOSITORY", "Calhooon/bsv-rs")
    listing = []
    for page in range(1, 11):
        answer = json.loads(subprocess.check_output(["gh", "api", (
            f"repos/{repository}/actions/artifacts?name={RECORD_ARTIFACT}"
            f"&per_page=100&page={page}")]))
        listing += answer["artifacts"]
        if len(answer["artifacts"]) < 100:
            break

    def fetch(artifact):
        archive = zipfile.ZipFile(io.BytesIO(subprocess.check_output(
            ["gh", "api", f"repos/{repository}/actions/artifacts/{artifact['id']}/zip"])))
        return {name: archive.read(name) for name in archive.namelist()}

    def is_ancestor(old, new):
        return subprocess.run(["git", "merge-base", "--is-ancestor", old, new],
                              cwd=args.repo, check=False).returncode == 0

    artifact, files = newest_record(listing, args.line, args.commit, fetch, is_ancestor)
    args.dest.mkdir(parents=True, exist_ok=True)
    if artifact is None:
        print(f"no {RECORD_ARTIFACT} of {args.line} carries to {args.commit}: the night runs complete")
        return 0
    for name, body in files.items():
        (args.dest / name).write_bytes(body)
    print(f"carrying from run {artifact['workflow_run']['id']}'s record (artifact {artifact['id']})")
    return 0


def lockfile_digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def report(args):
    commit = getattr(args, "commit", None)
    plan_path = getattr(args, "plan", None)
    the_plan = json.loads(Path(plan_path).read_text()) if plan_path else None
    record = findings = floors_note = None
    floors_read = True
    probe = bool(the_plan and the_plan.get("mode") == PROBE_MODE)
    diff_probe = bool(probe and the_plan.get("probe_base"))
    try:
        # A commit older than the floors record's split reads the older file. A probe at a
        # commit with neither, or any probe of a diff, reads none: its finished shards'
        # scores are still printed and it is not red for that reason. Every other run
        # judges the floors, so one at a commit with neither record is red, naming it.
        floors, floors_note = floors_at_commit(args.floors, judged=not diff_probe)
        if floors is None and not probe:
            raise ValueError(f"no floors record: {floors_note}; a run that judges the floors "
                             f"cannot pass without them")
        judged = floors_read = floors is not None
        floors = floors or {}
        if the_plan is None:
            result = collect(args.input, args.expected_shards, floors, floors_judged=judged)
        elif the_plan["mode"] == PROBE_MODE:
            # The probe (#705): its shards judged as a night's are (#1183), nothing carried and no
            # record written, so no night carries from a probe. A probe of a diff judges no
            # floor: its job is red on missing or broken evidence and while a mutant is
            # MISSED, SURVIVED STAGE ONE, NOT CONFIRMED, TIMEOUT, NOT RE-RUN or left out by
            # the bound, each named.
            expected = {(entry["surface"], entry["shard"]) for entry in the_plan["matrix"]}
            diff = the_plan.get("probe_base")
            listed = planned_mutants(the_plan) is not None
            # The surfaces whose plan holds a part of their shards (the bound left the rest
            # out, or the dispatch named these alone): a part is no fault of the evidence.
            only = the_plan.get("probe_only_shards") or {}
            part = {*(the_plan.get("probe_left_out") or {}), *(only.get("not_named") or {})}
            if expected or not (diff or listed):
                result = collect(args.input, None, floors, planned=expected, floor_files=False,
                                 floors_judged=diff is None and judged, probe=True,
                                 part_surfaces=part)
                # #1183: a shard of any probe that did not run to its end is named, and the
                # probe is red: what it did not judge is never read as nothing missed.
                result["unfinished"] = unfinished_shards(args.input, the_plan["matrix"],
                                                         result.get("stage_one_by_shard"),
                                                         result.get("no_entry_by_shard"))
                for row in result["unfinished"]:
                    result["errors"].append(
                        f"{row['surface']} {row['shard']}: did not finish ({row['why']}); "
                        + unjudged_words(row))
                # The fates a probe's confirmations leave are red and named: what a
                # confirmation did not reach is unfinished evidence, and a probe of a diff is
                # red on a MISSED mutant too (stage one and stage two left it alive, or a
                # timeout's lone re-run did). Until run 48743024809 (2026-12-11, a pull
                # request's diff: one confirmed missed mutant, the conclusion success) a
                # missed mutant was listed for a reader and failed nothing. A probe of a file
                # judges its missed mutants by the file's floor, as a night does: its plan is
                # the file whole (`plan` refuses `probe_shards` with it), and one its bound
                # cut judges no floor and is red on what the bound left out.
                for count, words in ((len(result.get("survivors") or ()) if diff else 0,
                                      MISSED_WORDS),
                                     (len(result.get("not_confirmed") or ()),
                                      "SURVIVED STAGE ONE, NOT CONFIRMED"),
                                     (len(result.get("reruns_not_run") or ()),
                                      "TIMEOUT, NOT RE-RUN")):
                    if count:
                        result["errors"].append(f"{plural(count, 'mutant')} {words}")
                # A mutant the bound left out was never run: the probe is red by that
                # alone, whatever its shards' numbering reads.
                left_out = sum(out["mutants"]
                               for out in (the_plan.get("probe_left_out") or {}).values())
                if left_out:
                    result["errors"].append(f"{plural(left_out, 'mutant')} {LEFT_OUT_WORDS}")
                # A file's floor is a figure of all its mutants: `plan` refuses
                # `probe_shards` with a probe of a file, and a plan that names a part of a
                # file's shards all the same judged no floor and is red here.
                if diff is None and only.get("not_named"):
                    result["errors"].append(FILE_PART_WORDS)
                result["probe_totals"] = probe_totals(result, the_plan)
                if result["errors"]:
                    result["complete"] = result["passed"] = False
                if diff:
                    # Each shard ran on the plan's own diff, by its digest.
                    for manifest in shard_manifests(args.input):
                        ran = json.loads(manifest.read_text()).get("probe_base") or {}
                        if ran.get("diff_sha256") != diff["diff_sha256"]:
                            result["errors"].append(f"{manifest.parent.name}: a shard not run "
                                                    f"on the plan's diff (#705)")
                            result["passed"] = False
            else:
                result = {"schema_version": 1, "cargo_mutants_version": "27.1.0",
                          "commits": [the_plan["commit"]], "complete": True, "files": [],
                          "errors": [], "passed": True, "survivors": []}
                # No shard to judge is green only where the plan lists no mutant. A plan
                # that lists some and holds no shard judged nothing: it is red on every
                # mutant it lists, as left out by its bound where the plan says so
                # (`probe_cut` refuses such a plan, so no plan this script writes is one).
                unjudged = sum(count or 0 for count in (planned_mutants(the_plan) or {}).values())
                left_out = sum(out["mutants"]
                               for out in (the_plan.get("probe_left_out") or {}).values())
                if left_out:
                    result["errors"].append(f"{plural(left_out, 'mutant')} {LEFT_OUT_WORDS}")
                elif unjudged:
                    result["errors"].append(f"{plural(unjudged, 'mutant')} {NO_SHARD_WORDS}")
                if result["errors"]:
                    result["probe_totals"] = {**probe_totals(result, the_plan),
                                              "not_judged": left_out or unjudged}
                    result["complete"] = result["passed"] = False
            result.update(mode=PROBE_MODE, probe=the_plan.get("probe"),
                          commit=the_plan["commit"],
                          run_id=getattr(args, "run_id", None)
                          or os.environ.get("GITHUB_RUN_ID", "local"))
            result["probe_surfaces"] = probe_surfaces(the_plan)
            # The shards this run was to judge, each with its mutants: what `join` reads.
            result["probe_shards"] = [{"surface": row["surface"], "shard": row["shard"],
                                       "mutants": row.get("mutants")}
                                      for row in the_plan["matrix"]]
            for key in ("probe_runner_minutes", "probe_left_out", "probe_only_shards"):
                if the_plan.get(key):
                    result[key] = the_plan[key]
            if diff:
                result["probe_base"] = diff
        elif the_plan.get("surface"):
            # One surface of the complete run alone: its shards against the plan's, its
            # files against their floors, nothing carried and no record written (a record
            # holds every measured file; a night carries from a complete run of them all).
            expected = {(entry["surface"], entry["shard"]) for entry in the_plan["matrix"]}
            result = collect(args.input, None, floors, planned=expected, floor_files=False,
                             floors_judged=judged)
            outside = sorted({s for s, _ in expected} - {the_plan["surface"]})
            if outside:
                result["errors"].append(f"a plan of the {the_plan['surface']} surface "
                                        f"alone names shards of {', '.join(outside)}")
                result["complete"] = result["passed"] = False
            result.update(mode="complete", surface=the_plan["surface"])
        else:
            # Cut 7: the night's shards against the plan's, then the carried figures.
            expected = {(entry["surface"], entry["shard"]) for entry in the_plan["matrix"]}
            if expected:
                result = collect(args.input, None, floors, planned=expected, floor_files=False,
                                 floors_judged=judged)
            else:
                result = {"schema_version": 1, "cargo_mutants_version": "27.1.0",
                          "commits": [the_plan["commit"]], "complete": True,
                          "files": [], "errors": [], "passed": True}
            base = None
            if the_plan["mode"] == "incremental":
                base = json.loads((args.base_record / "record.json").read_text())
            run_id = getattr(args, "run_id", None) or os.environ.get("GITHUB_RUN_ID", "local")
            rows, findings, errors, record = merge(result, the_plan, base, floors, run_id)
            # A floored UNJUDGED row names its floor in `collect` and again here: once.
            result["errors"] += [e for e in errors if e not in result["errors"]]
            result.update(files=rows, findings=findings, mode=the_plan["mode"],
                          complete_run=record["complete_run"],
                          passed=not result["errors"])
        if commit is not None and result["commits"] != [commit]:
            result["errors"].append(f"results describe {result['commits']}, "
                                    f"not the pinned commit {commit} (#629)")
            result["complete"] = result["passed"] = False
    except (OSError, KeyError, ValueError, TypeError) as error:
        result = {"schema_version": 1, "complete": False, "passed": False,
                  "files": [], "errors": [f"invalid mutation evidence: {error}"]}
        record = None
    write_json(args.output, result)
    # The record is the night's whole evidence, a floor's failure included; an
    # incomplete night (a missing shard, a failed baseline) writes none.
    record_output = getattr(args, "record_output", None)
    if record_output is not None and record is not None and result["complete"]:
        lockfile = getattr(args, "lockfile", None)
        if lockfile is not None:
            record["lockfile_sha256"] = lockfile_digest(lockfile)
            shutil.copyfile(lockfile, Path(record_output).parent / "Cargo.lock")
        if the_plan["mode"] == "complete":
            record["complete_run"]["lockfile_sha256"] = record.get("lockfile_sha256")
        write_json(Path(record_output), record)
    carried_from = result.get("complete_run")
    rerun_rule = result.get("timeout_rule") == "rerun"
    lines = ["## Mutation scores (#81)", "",
             *(["Score = caught / (caught + missed); a mutant that timed out in its shard's "
                "pass and again in its lone re-run (#781) is a timeout row below, neither a "
                "survivor nor a kill; unviable mutants are excluded."] if rerun_rule else
               ["Score = caught / (caught + missed + timeout); unviable mutants are excluded."]),
             *(["Floors: none judged (a probe of a diff judges no floor)."] if diff_probe else
               [f"Floors: {GATE_FLOOR}% on the gate paths; elsewhere `mutation_floors` "
                f"in `{args.floors}` (#602)."] if floors_note is None else
               [f"floors: not read at this commit ({floors_note})"]
               if not floors_read else
               [f"Floors: {GATE_FLOOR}% on the gate paths; elsewhere `mutation_floors`, "
                f"{floors_note} (#602)."]), "",
             *([f"Source commit: `{commit}` (the dispatch's, #629).", ""] if commit else []),
             *([f"Mode: {result['mode']}; the carried figures are the record's, the complete "
                f"run {carried_from['run_id']} at `{carried_from['commit']}` and the nights since "
                f"(cut 7).", ""] if carried_from and result.get("mode") == "incremental" else []),
             *([f"Mode: the {result['surface']} surface of the complete run alone: its "
                f"files judged against their floors, nothing carried, no record written "
                f"(a night carries from a complete run of every surface).", ""]
               if result.get("surface") else []),
             *([f"Mode: a probe of `{result['probe']}` alone in "
                f"{plural(probe_shard_count(result), 'shard')} (#705, #1183): nothing "
                f"carried, no record written.", *file_probe_lines(result), ""]
               if result.get("mode") == PROBE_MODE and not result.get("probe_base") else []),
             *(probe_lines(result) if result.get("probe_base") else []),
             *([callee_line(the_plan), ""] if the_plan else []),
             *([stage_text(result), ""] if stage_text(result) else []),
             "| File | Caught | Missed | Timeout | Unviable | Score | Floor | Result | Figure |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |"]
    for row in result["files"]:
        score = "n/a" if row["score_percent"] is None else f"{row['score_percent']:.2f}%"
        floor = f"{row['floor_percent']}%"
        if row["issue"]:
            floor = f"[{floor}]({row['issue']})"
        status = "PASS" if row["passed"] else "FAIL"
        if row["passed"] is None:
            status = "NO MUTANTS" if row["scope_complete"] else "PARTIAL"
            if result.get("probe_base") and row["generated"]:
                status = "PROBED"
            if row["scope_complete"] and row.get("no_viable"):
                status = "NO VIABLE MUTANTS"
            if row["scope_complete"] and row.get("unjudged"):
                status = "UNJUDGED"
        if row["file"] in unfinished_files(result):
            # #1183: a file of a probe's unfinished shard is never read as judged.
            status = "UNFINISHED"
        lines.append(f"| `{row['file']}` | {row['caught']} | {row['missed']} | "
                     f"{row['timeout']} | {row['unviable']} | {score} | {floor} | "
                     f"{status} | {provenance(row)} |")
    if any(row.get("unjudged") for row in result["files"]):
        lines += ["", "UNJUDGED: every judged mutant of the file timed out twice (#781), "
                  "so the oracle read no score, its mutants in the table below; a file "
                  "the night holds to a number (its floor, the gate's 80 or the default "
                  "80) so read fails as a floor with no measured file, so UNJUDGED and "
                  "green is a carried row's alone. NO VIABLE MUTANTS stays the label for a "
                  "file whose every mutant the compiler refuses."]
    if result.get("timeouts"):
        lines += ["", "### Timed out twice (#781), outside the denominator", "",
                  "| File | Mutant | Shard | Pass (s, limit) | Re-run (s, limit) | Method "
                  "| Test named |",
                  "| --- | --- | --- | ---: | ---: | --- | --- |"]
        for row in result["timeouts"]:
            named = ", ".join(f"`{test}`" for test in row["tests"]) or "none past a minute"
            if row["binary"]:
                named += f" (last binary `{row['binary']}`)"
            lines.append(f"| `{row['file']}` | `{row['mutant']}` | {row['shard']} "
                         f"| {row['pass_seconds']}, {row['pass_limit']} "
                         f"| {row['rerun_seconds']}, {row['rerun_limit']} | {row['method']} "
                         f"| {named} |")
    lines += ["", *(f"- {error}" for error in result["errors"])]
    if findings:
        lines += ["", "Carried below their floors (findings with their runs, not failures "
                  "of the night):", "", *(f"- {finding}" for finding in findings)]
    if result.get("mode") == PROBE_MODE:
        lines += caught_lines(result)
    markdown = "\n".join(lines) + "\n"
    args.output.with_suffix(".md").write_text(markdown)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            summary.write(markdown)
    print(markdown, end="")
    return 0 if result["passed"] else 1


def unfinished_files(result):
    """The files of the surfaces a probe's unfinished shards hold."""
    held = {row["surface"] for row in result.get("unfinished", [])}
    return {f for s, v in result.get("probe_surfaces", {}).items() if s in held
            for f in v["files"]}


def probe_surfaces(the_plan):
    """A probe's surfaces: each one's files, its mutants (on the diff, or the file's: the
    plan's listing; a plan without it, none named) and its shards."""
    listed = planned_mutants(the_plan)
    shards, most = Counter(), Counter()
    for entry in the_plan.get("matrix", []):
        shards[entry["surface"]] += 1
        most[entry["surface"]] = max(most[entry["surface"]], entry.get("mutants") or 0)
    return {surface: {"files": files, "shards": shards[surface],
                      "mutants": None if listed is None else listed.get(surface, 0),
                      **({"most": most[surface]} if most[surface] else {})}
            for surface, files in the_plan.get("files", {}).items()}


# Why a probe's shard did not finish when its own deadline stopped it; every other
# unfinished shard's job was cancelled (a cancel, or the job's time limit, which GitHub
# reports as cancelled) or failed before the shard's end.
DEADLINE_WHY = "it reached its deadline"
# Why a probe's shard did not judge a pass's mutants: the pass's unmutated baseline failed
# (a test of the tree, not of a mutant), the tests that failed named.
BASELINE_WHY = "its unmutated baseline failed"


# Why a shard that ran to its end is named all the same: a stage-one pass of it holds no
# entry for a mutant it was given (its file missing, not whole, or short), and such a mutant
# has no verdict.
NO_ENTRY_WHY = ("a stage-one pass of it holds no entry for a mutant it was given: its "
                "outcomes.json is missing, does not read whole, or is short")


def unfinished_shards(root, matrix, stage_one=None, no_entry=None):
    """Each shard of a probe's plan that did not run to its end: no `run.json` (the job was
    cancelled, timed out or failed before its upload), a record stopped by its deadline, one
    with no `finished` mark (the job was cancelled or timed out while it ran), or one a pass
    of which failed its unmutated baseline (#1183, the tests it failed named). Each row says
    how many of its mutants have no stage-one verdict (`not_judged_count`): the names its
    record gives, else its mutants less those `stage_one` (the judge's count a shard) holds.
    A shard that did run to its end is named too where a stage-one pass holds no entry for a
    mutant it was given (`no_entry`, the judge's names a shard, `without_entry`): those
    mutants are not judged, and they join the names of a shard that did not end, with the
    second reason said where the record did not name them itself. So no row counts fewer
    than its passes left without an entry, and none says every mutant has its verdict while
    one lacks its entry."""
    records = {}
    for manifest in shard_manifests(root):
        metadata = json.loads(manifest.read_text())
        records[(metadata.get("surface"), metadata.get("shard"))] = metadata
    found = []
    for entry in matrix:
        metadata = records.get((entry["surface"], entry["shard"]))
        failed = (metadata or {}).get("baseline_failed")
        if metadata is None:
            why = "no evidence: its job was cancelled, timed out or failed before its upload"
        elif metadata.get("incomplete"):
            why = DEADLINE_WHY
        elif failed:
            tests = sorted({name for row in failed for name in row.get("tests") or ()})
            why = (f"{BASELINE_WHY}: "
                   + (", ".join(f"`{name}`" for name in tests) if tests
                      else "no failing test named in its log"))
        elif not metadata.get("finished"):
            why = ("it stopped before its end: its job was cancelled, timed out or failed "
                   "while it ran")
        elif (no_entry or {}).get(f"{entry['surface']} {entry['shard']}"):
            why = NO_ENTRY_WHY
        else:
            continue
        judged = (stage_one or {}).get(f"{entry['surface']} {entry['shard']}")
        names = (metadata or {}).get("not_judged")
        lost = (no_entry or {}).get(f"{entry['surface']} {entry['shard']}")
        if why is not NO_ENTRY_WHY and without_entry(lost or (), names):
            # Two reasons, both said: what ended the shard, and the pass that holds no entry
            # for a mutant the shard's own record does not name.
            why = f"{why}; and {NO_ENTRY_WHY}"
        if lost and (why is NO_ENTRY_WHY or names is not None
                     or (metadata or {}).get("stage_one_done")):
            # The score's names join the shard's own, whatever ended the shard: an entry the
            # shard read and the score is not handed gives the score no verdict either.
            names = sorted({*(names or ()), *lost})
        if names is not None:
            count = len(names)
        elif metadata is not None and metadata.get("stage_one_done"):
            count = 0
        elif entry.get("mutants") is not None:
            count = max(0, entry["mutants"] - (judged or 0))
        else:
            count = None
        found.append({"surface": entry["surface"], "shard": entry["shard"],
                      "mutants": entry.get("mutants"), "why": why, "not_judged_count": count,
                      **({"not_judged": names} if names is not None else {})})
    return found


def probe_shard_count(result):
    """A probe of a file's shards as its plan holds them; one for a plan without its listing
    (#705, a score read before #1183)."""
    surfaces = result.get("probe_surfaces") or {}
    if not surfaces or any(v["mutants"] is None for v in surfaces.values()):
        return 1
    return sum(v["shards"] for v in surfaces.values())


def unjudged_words(row):
    """What an unfinished shard of a probe left without a stage-one verdict."""
    count, names = row.get("not_judged_count"), row.get("not_judged")
    if count == 0:
        return ("every mutant of it has its stage-one verdict; what it did not confirm is "
                "named below")
    if names:
        return f"{plural(len(names), 'mutant')} of it named below have no stage-one verdict"
    if count is not None:
        return f"{plural(count, 'mutant')} of it have no stage-one verdict"
    return "its mutants have no stage-one verdict"


def probe_totals(result, the_plan):
    """A probe's totals (#1183): mutants with a stage-one verdict, missed (a survivor stage
    two also left alive, or a timeout whose lone re-run did), survivors not confirmed,
    timeouts not re-run, and mutants not judged (an unfinished shard's, the bound's)."""
    unfinished = result.get("unfinished", [])
    return {"stage_one": sum((result.get("stage_one_by_shard") or {}).values()),
            "missed": len(result.get("survivors") or ()),
            "not_confirmed": len(result.get("not_confirmed") or ()),
            "not_rerun": len(result.get("reruns_not_run") or ()),
            "not_judged": sum((row["not_judged_count"] if row.get("not_judged_count") is not None
                               else row.get("mutants") or 0) for row in unfinished)
            + sum(out["mutants"] for out in (the_plan.get("probe_left_out") or {}).values())}


def totals_line(result):
    """The probe's totals in one line."""
    totals = result.get("probe_totals")
    if not totals:
        return None
    return (f"Judged at stage one {totals['stage_one']}; missed (confirmed) {totals['missed']}; "
            f"not confirmed {totals['not_confirmed']}; timeouts not re-run "
            f"{totals['not_rerun']}; not judged {totals['not_judged']}.")


def not_judged_lines(result):
    """A probe's unfinished shards on the scoreboard (#1183), each named red: CANCELLED where
    its job ended before the shard did, NOT JUDGED where its own deadline stopped it or a
    pass's baseline failed; then each survivor not confirmed and each timeout not re-run.
    The shards' verdicts are scored in the table whatever these lines say."""
    lines = [f"- {'CANCELLED' if row['why'].startswith(('no evidence', 'it stopped')) else 'NOT JUDGED'} "
             f"`{row['surface']}` shard {row['shard']}: it did not finish "
             f"({row['why']}); {unjudged_words(row)}, and the probe is red."
             + "".join(f"\n  - `{name}`" for name in row.get("not_judged") or ())
             for row in result.get("unfinished", [])]
    for row in result.get("not_confirmed", []):
        lines.append(f"- SURVIVED STAGE ONE, NOT CONFIRMED `{row['file']}` line {row['line']}"
                     + (f"-{row['end_line']}" if row.get("end_line", row["line"]) != row["line"]
                        else "")
                     + f": `{row['mutant']}` (shard {row['shard']}): its reaching rows did not "
                     f"catch it and stage two gave it no verdict before the shard's stop (it did "
                     f"not fit, the stop reached it, or its pass failed); a candidate, and the "
                     f"probe is red.")
    for row in result.get("reruns_not_run", []):
        lines.append(f"- TIMEOUT, NOT RE-RUN `{row['surface']}` shard {row['shard']}: "
                     f"`{row['mutant']}` timed out in its stage and the lone re-run did not fit "
                     f"before the shard's stop; the probe is red.")
    cost = result.get("probe_runner_minutes")
    if cost:
        lines.append(f"- {runner_minutes_text(cost, tick='`')}")
    for surface, out in (result.get("probe_left_out") or {}).items():
        lines.append(f"- {LEFT_OUT_WORDS}: {plural(out['mutants'], 'mutant')} of `{surface}` "
                     f"(shards {', '.join(out['shards'])}), not run:"
                     + "".join(f"\n  - `{name}`" for name in out.get("names") or ()))
    if result.get("probe_left_out") and result.get("commit") and result.get("probe_base"):
        hours = whole_plan_hours(cost)
        lines.append(f"- The dispatch that runs them alone (`probe_shards`): "
                     f"`{left_out_dispatch(result)}`; its score and this one are read as one "
                     f"by `nightly_mutants.py join`."
                     + (f" The whole plan in one run takes `probe_runner_hours={hours}`."
                        if hours else ""))
    elif result.get("probe_left_out") and result.get("commit"):
        lines.append(f"- {whole_file_words(result)} What the bound left out is not judged "
                     f"and neither is the file's floor: the probe is red.")
    only = result.get("probe_only_shards")
    if only:
        others = "; ".join(f"{plural(out['mutants'], 'mutant')} of `{surface}` (shards "
                           f"{', '.join(out['shards'])})"
                           for surface, out in only["not_named"].items())
        lines.append(f"- ONLY THE SHARDS NAMED (`probe_shards`): {', '.join(only['named'])}. "
                     f"The plan's other shards are another dispatch's, neither run nor judged "
                     f"here" + (f": {others}" if others else "") + ". This score and that "
                     "run's are read as one by `nightly_mutants.py join`.")
    return lines


def file_probe_lines(result):
    """A probe of a file's lines on the scoreboard (#1183): each missed mutant, each
    unfinished shard, survivor not confirmed and timeout not re-run named red, each surface's
    mutants of the file and its shards, and the totals."""
    lines = missed_lines(result) + not_judged_lines(result)
    for surface, held in (result.get("probe_surfaces") or {}).items():
        if held["mutants"] is None:
            continue
        if not held["shards"] and not held["mutants"]:
            lines.append(f"- `{surface}`: the file has no mutant, no shard; nothing is judged "
                         f"and the probe is green.")
        elif not held["shards"]:
            lines.append(f"- `{surface}`: {plural(held['mutants'], 'mutant')} of the file and "
                         f"no shard; nothing is judged and the probe is red.")
        else:
            lines.append(f"- `{surface}`: {plural(held['mutants'], 'mutant')} of the file in "
                         f"{plural(held['shards'], 'shard')}"
                         + (f", at most {held['most']} a shard." if held.get("most")
                            else "."))
    if totals_line(result):
        lines.append(f"- {totals_line(result)}")
    return [""] + lines if lines else []


def missed_lines(result):
    """Each missed mutant of a probe (#705): its file, its line, the mutation in the tool's
    words, the stage whose set it survived; MISSED is a survivor stage two also left alive
    (or a timeout its lone re-run left alive), never a survivor of stage one alone."""
    survived = {"two": "stage one and stage two, the shard's whole set",
                "rerun": "a timeout's lone re-run, the shard's whole set",
                "one": "stage one, its reaching rows"}
    return [f"- MISSED `{row['file']}` line {row['line']}"
            + (f"-{row['end_line']}" if row.get("end_line", row["line"]) != row["line"] else "")
            + f": `{row['mutant']}` (its span meets a changed line; survived "
            f"{survived.get(row['stage'], row['stage'])})"
            for row in result.get("survivors", [])]


# The scoreboard's rows of caught mutants at most: a step's summary holds one mebibyte, and
# a probe under a raised bound can catch thousands; every row is in `mutation-summary.json`.
CAUGHT_LINES = 500


def caught_lines(result):
    """A probe's caught mutants on the scoreboard, each with the stage that caught it and the
    tests its shard's record names (`caught_by`): a few names, sorted, how many failed
    in all, and the test binary. The tool's `outcomes.json` names no test, so a kill whose
    record names none (a log the shard could not read) says so. CAUGHT_LINES rows at most,
    then one line that counts the rest and says where every row is."""
    kills = result.get("stage_kills") or []
    if not kills:
        return []
    stages = {"one": "stage one", "two": "stage two", "rerun": "its lone re-run"}
    lines = ["", "### Caught mutants and the tests that failed", "",
             f"Each mutant a probe caught, the stage that caught it and the tests libtest "
             f"reported failed in the tool's log of it (at most {CAUGHT_BY_NAMES} names, sorted, "
             f"and the count of all; cargo stops at the test binary that failed, so "
             f"binaries after it did not run). The same rows are `stage_kills` in "
             f"`mutation-summary.json`.", ""]
    for row in kills[:CAUGHT_LINES]:
        line = f"- `{row['mutant']}`: {stages.get(row['stage'], row['stage'])}, "
        found = row.get("caught_by")
        if found is None:
            line += "its record names no test."
        elif not found["tests"]:
            line += ("no test named as failed in its log"
                     + (f" (the binary `{found['binary']}` ended without one)."
                        if found["binary"] else "."))
        else:
            more = found["failed"] - len(found["tests"])
            line += (", ".join(f"`{test}`" for test in found["tests"])
                     + (f" and {more} more" if more else "")
                     + (f" (`{found['binary']}`)." if found["binary"] else "."))
        lines.append(line)
    if len(kills) > CAUGHT_LINES:
        lines.append(f"- and {len(kills) - CAUGHT_LINES} more caught mutants, each in "
                     f"`stage_kills` of `mutation-summary.json`.")
    return lines


def probe_lines(result):
    """A probe of a diff's lines on the scoreboard (#705): its mode, each missed mutant (its
    file, its line, the mutation in the tool's words, the stage whose set it survived), the
    counts, and where the tool's own files are."""
    diff = result["probe_base"]
    rows = result["files"]
    counts = {kind: sum(row[kind] for row in rows) for kind in OUTCOMES.values()}
    unfinished = result.get("unfinished", [])
    surfaces = result.get("probe_surfaces", {})
    # The diff's mutants are the plan's listing; the shards whose records the score reads
    # hold fewer candidates where the bound left shards out, a shard left no record or a
    # shard took a stated field deletion out of its candidates (#705), and the line says both
    # (a plan read without its listing gives the records' count alone).
    reported = sum(row["generated"] for row in rows)
    listed = [held["mutants"] for held in surfaces.values()]
    on_diff = sum(listed) if listed and None not in listed else reported
    mutants = (f"{on_diff} mutants" if on_diff == reported else
               f"{on_diff} mutants on the diff, {reported} of them candidates of the shards "
               f"that reported")
    lines = [f"Mode: a probe of the diff against {diff['ref']} ({len(diff['files'])} files, "
             f"{mutants}), from the merge base "
             f"`{diff['merge_base']}` (#705): only the mutants on the lines the commit adds or "
             f"changes (a moved or renamed line counts as added); nothing carried, no record "
             f"written, no floor judged. Every mutant is judged in stage one first; stage two "
             f"and the lone re-runs run in the time left (#1183). The probe is red while a "
             f"mutant is MISSED (stage one and stage two left it alive: a test that catches it "
             f"or an entry of `.cargo/mutants.d/` that states it equivalent ends that), "
             f"SURVIVED STAGE ONE, NOT CONFIRMED, TIMEOUT, NOT RE-RUN or not judged, each "
             f"named, and on missing or broken evidence.", ""]
    lines += missed_lines(result)
    lines += not_judged_lines(result)
    no_shard = surfaces and not any(s["shards"] for s in surfaces.values())
    if no_shard and not on_diff:
        lines += ["- The diff's lines meet no mutant: no shard ran and nothing is judged; "
                  "the probe is green."]
    elif no_shard:
        lines += [f"- No shard ran: none of the diff's {plural(on_diff, 'mutant')} is judged, "
                  f"and the probe is red."]
    elif not result.get("survivors") and unfinished:
        lines += ["- No mutant missed in the shards that finished; the shards named above "
                  "did not, so this is no clean pass."]
    elif not result.get("survivors") and (result.get("not_confirmed")
                                          or result.get("reruns_not_run")):
        lines += ["- No mutant missed in the confirmations that ran; the survivors and "
                  "timeouts named above were not confirmed, so this is no clean pass."]
    elif not result.get("survivors") and (result.get("probe_left_out")
                                          or result.get("probe_only_shards")):
        lines += ["- No mutant missed in the shards this run judged; the plan's other shards "
                  "named above were not judged here, so this alone is no clean pass of the "
                  "diff."]
    elif not result.get("survivors"):
        # Every timeout here was re-run alone: one not re-run is named in the branch above.
        lines += ["- No mutant missed." if not counts["timeout"] else
                  f"- No mutant missed; {counts['timeout']} timed out twice and are neither "
                  f"missed nor caught (see the timeout table)."]
    by_file = {row["file"]: row for row in rows}
    for surface, held in surfaces.items():
        if not held["shards"]:
            # No shard of it here: the diff gives it no mutant, or its shards are not this
            # run's (the bound left them out, or the dispatch named others).
            lines.append(f"- `{surface}`: no mutant on the diff, no shard." if not held["mutants"]
                         else f"- `{surface}`: {plural(held['mutants'], 'mutant')} on the diff, "
                              f"no shard of it in this run.")
            continue
        summed = {kind: sum(by_file[f][kind] for f in held["files"] if f in by_file)
                  for kind in OUTCOMES.values()}
        listed = ("" if held["mutants"] is None
                  else f"{plural(held['mutants'], 'mutant')} on the diff in ")
        lines.append(f"- `{surface}`: {listed}{plural(held['shards'], 'shard')}; caught "
                     f"{summed['caught']}, missed {summed['missed']}, timeout "
                     f"{summed['timeout']}, unviable {summed['unviable']}.")
    lines += ["", *([totals_line(result)] if totals_line(result) else []),
              f"Caught {counts['caught']}, missed {counts['missed']}, timeout "
              f"{counts['timeout']}, unviable {counts['unviable']}. The tool's own `missed.txt` "
              f"and `outcomes.json` of each pass are in each shard's `mutants-<label>-attempt-<n>` artifact; "
              f"stage two's `missed.txt` (`stage/2/<n>/`, a second pass for the mutants the tool "
              f"lists twice) is the survivors, stage one's lists what stage two re-ran.", ""]
    return lines


def joined_scores(scores):
    """Two or more scores of one probe of a diff as one (`join`): the earliest the run whose
    plan held every shard it could (its bound left the rest out), the others the dispatches
    of `probe_shards` that ran what was left. The totals are the scores' summed, a mutant
    not judged the one of a shard no run was given or that did not finish; the errors are
    each run's own but the one for what its bound left out, which another run answers or the
    join names again.

    Raises `ValueError`, in words, for scores that are not one probe's: a score that is no
    probe's or holds no shards (written before `probe_shards`), a probe of a file's (it runs
    whole and is judged by its floor, so it has no part to join), another commit, diff or
    listing, a surface in shards of two counts, a surface whose tests ran at two opt-levels
    (#1183), or a shard two of the runs judged."""
    first = scores[0]

    def plan_of(score):
        return (score.get("commit"), score["probe_base"].get("diff_sha256"),
                {surface: held.get("mutants")
                 for surface, held in score["probe_surfaces"].items()})

    for score in scores:
        if (not isinstance(score, dict) or score.get("mode") != PROBE_MODE
                or score.get("probe_shards") is None
                or not isinstance(score.get("probe_surfaces"), dict)):
            raise ValueError(f"run {score.get('run_id') if isinstance(score, dict) else '?'}: "
                             f"no probe's score with its shards")
        if not isinstance(score.get("probe_base"), dict):
            raise ValueError(f"run {score.get('run_id')}: a probe of a file, which runs whole "
                             f"and is judged by its floor: it has no part to join")
    for score in scores:
        if plan_of(score) != plan_of(first):
            raise ValueError(f"run {score.get('run_id')} measured another commit, diff or "
                             f"listing than run {first.get('run_id')}")
    for surface in sorted({s for score in scores for s in score["probe_surfaces"]}):
        # #1183: a score written before the level was recorded ran at the profile's own.
        found = {str((score.get("test_opt_levels") or {}).get(surface, TEST_OPT_LEVEL_DEFAULT))
                 for score in scores if surface in score["probe_surfaces"]}
        if len(found) > 1:
            raise ValueError(f"`{surface}` ran its tests at opt-levels "
                             f"{', '.join(sorted(found))} in the runs: one score joins no "
                             f"two levels")
    ran = Counter((row["surface"], row["shard"]) for score in scores
                  for row in score["probe_shards"])
    twice = sorted(f"{s} {shard}" for (s, shard), count in ran.items() if count > 1)
    if twice:
        raise ValueError(f"judged by two of the runs: {', '.join(twice)}")

    def not_run_by(score):
        """The shards a run's plan held and it was not given: its bound's and its dispatch's."""
        apart = (score.get("probe_only_shards") or {}).get("not_named") or {}
        return [*(score.get("probe_left_out") or {}).items(), *apart.items()]

    named = set(ran) | {(surface, shard) for score in scores
                        for surface, out in not_run_by(score) for shard in out["shards"]}
    counts: dict[str, set[int]] = {}
    for surface, shard in named:
        counts.setdefault(surface, set()).add(int(shard.split("/")[1]))
    if any(len(found) != 1 for found in counts.values()):
        raise ValueError("a surface in shards of two counts: the runs planned it apart")
    in_no_run: dict[str, dict] = {}
    for surface, (count,) in ((s, tuple(found)) for s, found in sorted(counts.items())):
        for index in range(count):
            if (surface, f"{index}/{count}") not in ran:
                in_no_run.setdefault(surface, {"shards": []})["shards"].append(f"{index}/{count}")
    listed = sum(held.get("mutants") or 0 for held in first["probe_surfaces"].values())
    not_run = listed - sum(row.get("mutants") or 0 for score in scores
                           for row in score["probe_shards"])
    totals: Counter = Counter()
    for score in scores:
        held = score.get("probe_totals") or {}
        for key in ("stage_one", "missed", "not_confirmed", "not_rerun"):
            totals[key] += held.get(key, 0)
        totals["not_judged"] += held.get("not_judged", 0) - sum(
            out["mutants"] for out in (score.get("probe_left_out") or {}).values())
    totals["not_judged"] += not_run
    left_out = re.compile(rf"\d+ mutants? {re.escape(LEFT_OUT_WORDS)}")
    errors = [f"run {score.get('run_id')}: {error}" for score in scores
              for error in score.get("errors") or () if not left_out.fullmatch(error)]
    if in_no_run:
        errors.append(f"{plural(not_run, 'mutant')} NOT JUDGED: in no run's shards")

    def every(key):
        return [row for score in scores for row in score.get(key) or ()]

    return {"mode": PROBE_MODE, "joined": [str(score.get("run_id")) for score in scores],
            "commit": first.get("commit"), "probe_base": first["probe_base"],
            "probe_surfaces": first["probe_surfaces"], "probe_totals": dict(totals),
            "survivors": every("survivors"), "not_confirmed": every("not_confirmed"),
            "reruns_not_run": every("reruns_not_run"), "unfinished": every("unfinished"),
            "in_no_run": in_no_run, "errors": errors, "passed": not errors}


def join(args):
    """A diff probe's scores read as one (`joined_scores`): the `mutation-summary.json` of the
    run whose bound left shards out and of each dispatch of `probe_shards` that ran them, as
    `gh run download <run id> --name mutation-summary` writes them. It prints the joined
    score in the scoreboard's own lines (each missed mutant, each shard that did not finish,
    each survivor not confirmed and timeout not re-run, the shards no run was given with the
    dispatch that runs them, the totals) and exits 0 only where every mutant of the plan was
    judged and none of the runs is red for another reason. A probe's own jobs hold no token,
    so no run reads another's score: the join is made where both are downloaded.

    Refuses (`SystemExit`) a score it cannot read (no such file, no JSON) and scores that
    are not one probe's, in `joined_scores`' words."""
    try:
        joined = joined_scores([json.loads(Path(path).read_text()) for path in args.summary])
    except (OSError, ValueError) as fault:
        raise SystemExit(f"these scores are not one probe's: {fault}")
    runs = joined["joined"]
    lines = ["## Mutation probe, joined", "",
             f"Mode: a probe of the diff against {joined['probe_base']['ref']} (from the merge "
             f"base `{joined['probe_base']['merge_base']}`) at `{joined['commit']}`, read as "
             f"one from {plural(len(runs), 'run')}: {', '.join(runs)}.", "",
             *missed_lines(joined), *not_judged_lines(joined)]
    dispatch = left_out_dispatch({**joined, "probe_left_out": joined["in_no_run"]})
    for surface, out in joined["in_no_run"].items():
        lines.append(f"- NOT JUDGED: `{surface}` shards {', '.join(out['shards'])} are in no "
                     f"run; the dispatch that runs them alone: `{dispatch}`.")
    lines += ["", totals_line(joined), "", *(f"- {error}" for error in joined["errors"])]
    if joined["passed"]:
        lines.append("- Every mutant of the plan is judged across the runs and none is red.")
    markdown = "\n".join(lines) + "\n"
    if getattr(args, "output", None) is not None:
        write_json(args.output, joined)
        args.output.with_suffix(".md").write_text(markdown)
    print(markdown, end="")
    return 0 if joined["passed"] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="operation", required=True)
    runner = subs.add_parser("run")
    runner.add_argument("--surface", choices=[*SURFACES, PROBE_REST], required=True)
    runner.add_argument("--shard", default="0/1")
    runner.add_argument("--file", action="append", default=[])
    runner.add_argument("--output", type=cli_paths.output_path, required=True)
    runner.add_argument("--commit", help="the pin job's commit; the checkout must be at it (#629)")
    runner.add_argument("--plan", type=Path, help="the night's plan: its files for the surface (cut 7)")
    runner.add_argument("--stages", type=int, choices=(1, CONFIRMATION_STAGES),
                        default=CONFIRMATION_STAGES,
                        help="2: a survivor confirmed in two stages (#705, the default); "
                             "1: the shard's one pass")
    runner.add_argument("--deadline-minutes", type=float, default=None,
                        help="stop the shard this many minutes after the step's start and "
                             "write its record incomplete by time (#705; the workflow's "
                             "SHARD_DEADLINE_MINUTES)")
    runner.set_defaults(func=run)
    timer = subs.add_parser("timing", help="a run's shard minutes from its artifacts (#705)")
    timer.add_argument("--artifacts", type=Path, required=True,
                       help="the run's `mutants-*` artifacts as `gh run download` writes them")
    timer.add_argument("--jobs", type=Path, required=True,
                       help="`gh run view <id> --json jobs` of the run")
    timer.add_argument("--run-id", required=True)
    timer.add_argument("--commit", required=True)
    timer.add_argument("--output", type=cli_paths.output_path, required=True)
    timer.set_defaults(func=timing)
    packer = subs.add_parser("package")
    packer.add_argument("--run", type=Path, required=True)
    packer.add_argument("--output", type=cli_paths.output_path, required=True)
    packer.set_defaults(func=package)
    reporter = subs.add_parser("report")
    reporter.add_argument("--input", type=Path, required=True)
    reporter.add_argument("--output", type=cli_paths.output_path, required=True)
    reporter.add_argument("--expected-shards", type=int)
    reporter.add_argument("--floors", type=Path, default=FLOORS_RECORD,
                          help="the record whose mutation_floors member holds the floors (#602)")
    reporter.add_argument("--commit", help="the pin job's commit, which every shard must name (#629)")
    reporter.add_argument("--plan", type=Path, help="the night's plan: its shards and measured files")
    reporter.add_argument("--base-record", type=Path,
                          help="the directory of the record the night carries from")
    reporter.add_argument("--record-output", type=cli_paths.output_path, help="where the merged record is written")
    reporter.add_argument("--lockfile", type=Path, help="the Cargo.lock every shard built")
    reporter.add_argument("--run-id", help="this run's id (default: GITHUB_RUN_ID)")
    reporter.set_defaults(func=report)
    planner = subs.add_parser("plan", help="the files the reach rule re-measures tonight (cut 7)")
    planner.add_argument("--commit", required=True, help="the pinned commit")
    planner.add_argument("--mode", choices=("incremental", "complete"), default="incremental")
    planner.add_argument("--base-record", type=Path,
                         help="the directory of the record to carry from (absent: complete)")
    planner.add_argument("--repo", type=Path, default=Path("."))
    planner.add_argument("--output", type=cli_paths.output_path, required=True)
    planner.add_argument("--probe", default=None,
                         help="one measured file, measured alone in shards by its mutants "
                              "and recorded nowhere (the dispatch's probe_file input; empty: none, #705)")
    planner.add_argument("--probe-base", default=None,
                         help="a ref or a sha: measure only the mutants on the lines the commit "
                              "adds or changes against its merge base with it (the dispatch's "
                              "probe_base input; empty: none, #705)")
    planner.add_argument("--surface", default=None,
                         help="one surface of the complete run, measured alone, judged "
                              "against its floors and recorded nowhere (the dispatch's "
                              "surface input, with the complete mode; empty: every surface)")
    planner.add_argument("--probe-runner-hours", default=None,
                         help="the dispatch's probe_runner_hours input: a probe's bound in "
                              "runner-hours for one run (empty: PROBE_RUNNER_MINUTES, #1183)")
    planner.add_argument("--probe-shards", default=None,
                         help="the dispatch's probe_shards input: the probe's shards to run "
                              "and no other, by their labels `<surface>-<index>-<count>` apart "
                              "by commas or spaces (the ones an earlier run's bound left "
                              "out; a probe of a diff's alone; empty: every shard the bound "
                              "holds)")
    planner.add_argument("--max-parallel", default=None,
                         help="the dispatch's heavy_max_parallel input, 1 to 40 (empty: the window, #791)")
    planner.add_argument("--at", type=lambda text: datetime.fromisoformat(text).astimezone(timezone.utc),
                         default=None, help="the time to read the windows at, ISO 8601 (default: now, UTC, the plan step's clock; the workflow passes none)")
    planner.set_defaults(func=plan)
    joiner = subs.add_parser("join", help="read the scores of a probe's runs as one: the "
                                          "run whose bound left shards out and the "
                                          "dispatches of probe_shards that ran them")
    joiner.add_argument("summary", type=Path, nargs="+",
                        help="each run's mutation-summary.json, the earliest run's before "
                             "the others")
    joiner.add_argument("--output", type=cli_paths.output_path, default=None,
                        help="where the joined score is written (its scoreboard beside it, .md)")
    joiner.set_defaults(func=join)
    finder = subs.add_parser("latest-record", help="download the record the night carries from")
    finder.add_argument("--line", required=True)
    finder.add_argument("--commit", required=True)
    finder.add_argument("--repo", type=Path, default=Path("."))
    finder.add_argument("--dest", type=cli_paths.output_path, required=True)
    finder.set_defaults(func=latest_record)
    differ = subs.add_parser("probe-diff", help="read a probe's diff; skip a run that measures "
                                                "no file (#705)")
    differ.add_argument("--base", required=True, help="the dispatch's probe_base input")
    differ.add_argument("--commit", required=True, help="the pinned commit")
    differ.add_argument("--probe", default=None, help="the dispatch's probe_file input")
    differ.add_argument("--mode", default="incremental", help="the dispatch's mode input")
    differ.add_argument("--repo", type=Path, default=Path("."))
    differ.set_defaults(func=probe_diff_step)
    alone = subs.add_parser("fuzz-alone", help="a run of the timed fuzz alone: refuse another "
                                               "run's input, write the fuzz stage's slots")
    alone.add_argument("--commit", required=True, help="the pinned commit")
    alone.add_argument("--inputs", required=True, help="the dispatch's inputs, `toJSON(inputs)`")
    alone.add_argument("--at", type=lambda text: datetime.fromisoformat(text).astimezone(timezone.utc),
                       default=None, help="the time to read the windows at, ISO 8601 (default: now, UTC)")
    alone.set_defaults(func=fuzz_alone)
    verdict = subs.add_parser("fuzz-verdict", help="a fuzz target's verdict: red on a libFuzzer "
                                                   "status not 0 or a failing input written")
    verdict.add_argument("--target", required=True, help="the fuzz target")
    verdict.add_argument("--status", required=True, type=int, help="libFuzzer's exit status")
    verdict.add_argument("--artifacts", required=True, help="the directory of -artifact_prefix=")
    verdict.add_argument("--stats", required=True, help="the stat lines the log's filter printed")
    verdict.set_defaults(func=fuzz_verdict_step)
    pinner = subs.add_parser("pin", help="pin the run to the dispatch's commit (#629)")
    pinner.add_argument("--commit", required=True, help="the dispatch's commit, a full sha")
    pinner.add_argument("--line", required=True, help="the line the commit must be on")
    pinner.add_argument("--head", default=None,
                        help="the dispatch's probe_head input: a branch of this repository or a "
                             "full sha on one, pinned in the commit's place (empty: none, #705)")
    pinner.add_argument("--requested", default=None,
                        help="the dispatch's commit input as given (empty: none)")
    pinner.add_argument("--probe-base", default=None, help="the dispatch's probe_base input")
    pinner.add_argument("--repo", type=Path, default=Path("."))
    pinner.set_defaults(func=pin)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

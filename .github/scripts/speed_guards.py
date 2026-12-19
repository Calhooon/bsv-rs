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
- `fuzz`: the fuzz targets whose library the compiler builds differently on A and on B and
  that a changed path can reach by the code they run (`select_by_lists` over `reach_by_path`),
  each for ten minutes on B, from its checked-in corpus;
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
build (`EVERY_TARGET`: the manifests, the build script, the toolchain, `fuzz/` but the seed
generator `fuzz/corpus-gen/`, which no target's build reads, `NO_TARGET_UNDER`); a list that
cannot be made, or a set with no list, runs every target. A file read through `include_str!`
or `include_bytes!` is in the list as a source is. Removing a flag's `cfg` changes a file every
list names, so every target runs then.

The lists of the shipped set name every shipped file (the fuzz crate builds the library with
every module on), so they alone run every target on any change of shipped code. A target the
lists select therefore runs only when the reach rule selects it too (`reach_by_path`, on A's
tree and on B's): a changed path reaches a target when it is a file of a module the target can
run, those being the modules its own files name and every module those can run by the module
graph's test (`module_graph`: the manifest, the order and each use against the order, a use by
a file every module stands on counting as every module's) and each `impl` in a module for
another's type (`impl_edges`: a module that invokes a macro, of any file, whose body holds the
word `impl` counts as one every module can run), when it is a file one of those modules
reads into its build (`borrowed_files`) or the target's own files include
(`target_includes`), or when it reaches every build; a unit-test file reaches none. A reason of the lists that is no changed path (a list not made, a file
outside the tree) runs the target whatever the reach rule says, and a reach rule that cannot be
computed on either tree leaves the lists to decide. Each target left out names the rule that
left it out.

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
        --outcome <outcome> --attempt <n> --output <file> [--detail <key>=<value> ...]
    python3 -B .github/scripts/speed_guards.py verdict --cells <dir> --plan <plan.json>
        --rows <text> --attempt <n> --result <guard>=<result> ... --output <guards.json>

`plan` writes `plan.json` (with each commit's pins and the guards whose pins differ, the targets
to fuzz and the ones left out, each with its reasons, also printed on stderr) and prints
the workflow's outputs (`key=value`, one a line): the fuzz matrix, its count and the fuzz
toolchain and tool versions read from B's `nightly.yml`. `pins` prints the corpus and fixture
commits of a `ci.yml` and, as a multi-line output, its node fixture list.
`verdict` writes `guards.json` and exits 1 naming each red guard, 0 when every guard is green;
of the cells of one guard, side and target it reads the one of the highest run attempt (`cell
--attempt`), so a re-run of a run's failed jobs is read by its own cells; a cell of an earlier
attempt than the verdict's (`--attempt`) counts only where the guard's job ended `success` in the
verdict's attempt (`--result`, each guard's `needs.<job>.result`).
`reach` is the reach rule alone (`select_targets`), read by `ci.yml`'s corpus replay (`fuzz corpus replay`)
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
import affected_tests as affected  # noqa: E402
import cli_paths  # noqa: E402
import rows_from_sources  # noqa: E402
import speed_stage1  # noqa: E402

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


# The test that holds every use of one module by another (#1331): each module with the modules
# it may use (`ORDER`), the modules every module may use (`OPEN`), and each use against the
# order that stands, by its file and its text (`ROWS`). It reads every path into the crate with
# every feature on, so a use under a feature's `cfg` is in it; a use it meets in neither table
# fails it, and so does a row no use matches. The reach rule takes its edges from these tables.
MODULE_GRAPH_TEST = "tests/arch_module_graph_1331.rs"
RUST_STRING = r'"((?:[^"\\]|\\.)*)"'


def const_block(text: str, name: str) -> str | None:
    """The body of `const <name>: ... = &[ ... ];` in a Rust source, or None."""
    found = re.search(rf"^const {name}\b[^=]*=\s*&\[", text, flags=re.MULTILINE)
    if not found:
        return None
    end = text.find("\n];", found.end())
    return None if end < 0 else text[found.end() : end]


def module_graph(root: Path, modules: dict[str, list[str]], exported: dict[str, str],
                 borrowed: dict[str, set[str]] | None = None) -> tuple[dict[str, set[str]], list[str]]:
    """Each module with every module whose code it can run: the modules the manifest builds it
    on (`manifest_modules`), the ones the module order lets it use, and, for each use against
    that order (a lower module's line under a higher module's feature, a module every module
    stands on that names a higher one), the module it names. A row of a file no module owns
    (`src/error*`, `src/util/`, the crate root's helpers) is a use by every module, since every
    module stands on those files, and a row of a file another subtree declares by `#[path]`
    (`borrowed`) is also a use by each module that declares it. Beside the graph, each reason it
    could not be read whole; the caller then runs every target."""
    graph = {m: set(deps) for m, deps in modules.items()}
    every = set(modules)
    path = root / MODULE_GRAPH_TEST
    if not path.is_file():
        return graph, [f"{MODULE_GRAPH_TEST} is not in the tree, so no use between modules is known"]
    text = path.read_text(encoding="utf-8")
    problems: list[str] = []
    order = const_block(text, "ORDER")
    rows = const_block(text, "ROWS")
    if order is None or rows is None:
        return graph, [f"{MODULE_GRAPH_TEST} holds no ORDER or no ROWS table"]
    entries = re.findall(r'\(\s*"(\w+)",\s*&\[([^\]]*)\]\s*,?\s*\)', order)
    if len(entries) != len(re.findall(r'\(\s*"', order)):
        problems.append(f"an entry of ORDER in {MODULE_GRAPH_TEST} is not read")
    placed = set()
    for name, deps in entries:
        placed.add(name)
        if name in graph:
            graph[name] |= {d for d in re.findall(r'"(\w+)"', deps) if d in modules}
    problems += [f"module {m} has no entry in ORDER of {MODULE_GRAPH_TEST}" for m in sorted(every - placed)]
    found = re.findall(rf'\(\s*"(src/[^"]+)",\s*{RUST_STRING},\s*\d+\s*,\s*{RUST_STRING}\s*,?\s*\)', rows, flags=re.DOTALL)
    if len(found) != len(re.findall(r'\(\s*"src/', rows)):
        problems.append(f"a row of ROWS in {MODULE_GRAPH_TEST} is not read")
    for file, used, _ in found:
        home = file[len("src/") :].split("/", 1)[0].removesuffix(".rs")
        named = {w for w in re.findall(r"[A-Za-z_]\w*", used) if w in modules}
        heads = re.findall(r"\bcrate::([A-Za-z_]\w*)", used)
        for body in affected.crate_groups(used, "crate"):
            heads += affected.group_heads(body)
        named |= {exported[h] for h in heads if exported.get(h) in modules}
        if not named or any(h not in modules and h not in exported for h in heads):
            named = set(every)
        homes = {home} | (borrowed or {}).get(file, set())
        for user in sorted(homes & every) if homes <= every else sorted(every):
            graph[user] |= named - {user}
    return graph, problems


# An `impl` item: at the start of the source or after the end of an item, a block's opening or
# an attribute (an `impl Trait` type follows `->`, `(`, `,` or `:` instead), on a line of its own
# or not (a macro's body).
IMPL_HEAD = re.compile(r"(?:\A|[;{}\]])\s*(?:unsafe\s+)?impl\b([^{;]*)\{")
# A type's name: camel case, after any leading underscores (`_Planted` is one, as rustc reads it).
TYPE = r"_*[A-Z]\w*"
TYPE_NAME = re.compile(rf"\b(?:struct|enum|trait|union)\s+({TYPE})")
# A second name of a type: `type X = ...;` and a renaming import `use a::B as X;`.
ALIAS = re.compile(rf"\btype\s+({TYPE})\b[^=;]*=([^;]*);")
RENAME = re.compile(rf"\b({TYPE})\s+as\s+({TYPE})")
USE = re.compile(r"\buse\s[^;]*;")
# A macro's definition, its name and the opening of its body; the word `impl` as a token of a
# macro's body (comments are out and literals emptied before it is read; `my_impl` is another
# word, `$impl` is counted); and a second name of a macro (`use a::m as n;`).
MACRO_DEFINITION = re.compile(r"\bmacro_rules\s*!\s*(\w+)\s*([({\[])")
MACRO_IMPL = re.compile(r"\bimpl\b")
MACRO_RENAME = re.compile(r"\b(\w+)\s+as\s+(\w+)")
# A path into the standard library or serde names no type of this crate.
FOREIGN_PATH = re.compile(r"\b(?:std|core|alloc|fmt|serde|io|error|hash|ops|cmp|convert|iter|borrow|future|task|pin)(?:\s*::\s*\w+)+")


def macro_bodies(code: str) -> list[tuple[str, str]]:
    """Each `macro_rules!` definition of a source (comments out, literals emptied): its name
    and its body."""
    out: list[tuple[str, str]] = []
    for found in MACRO_DEFINITION.finditer(code):
        opening, depth, end = found.group(2), 1, found.end()
        while end < len(code) and depth:
            depth += (code[end] == opening) - (code[end] == rows_from_sources.CLOSING[opening])
            end += 1
        out.append((found.group(1), code[found.end() : end]))
    return out


def impl_macros(codes: dict[str, str]) -> set[str]:
    """The names of every macro, of any file, that can write an `impl`: one whose body holds the
    word `impl` anywhere (`MACRO_IMPL`), whatever arm, repetition, attribute or parenthesis it
    stands in, one whose body invokes such a macro, and each second name a `use ... as` gives one
    of these. No arm is read, so a macro writing an `impl` only for a type it declares itself
    counts too: an over-count, the price of a rule no form of a macro can escape."""
    bodies = [body for code in codes.values() for body in macro_bodies(code)]
    found = {name for name, body in bodies if MACRO_IMPL.search(body)}
    renames = [pair for code in codes.values() for statement in USE.findall(code) for pair in MACRO_RENAME.findall(statement)]
    while True:
        more = {name for name, body in bodies if name not in found and invokes(body, found)}
        more |= {new for old, new in renames if old in found and new not in found}
        if not more:
            return found
        found |= more


def invokes(code: str, macros: set[str]) -> bool:
    """Whether a source invokes one of the named macros (`name!`, by any path)."""
    return any(re.search(rf"\b{re.escape(m)}\s*!", code) for m in macros)


def impl_edges(files: dict[str, str], tests: set[str], modules: dict[str, Any],
               borrowed: dict[str, set[str]] | None = None) -> dict[str, set[str]]:
    """The modules whose code can run a module's `impl` without naming that module: each `impl`
    under `src/<h>/` whose header names no type of `h`'s own (a value of one is made by code that
    names `h`; a name is `h`'s own when only `h` defines it or the impl's file does) and whose
    self type or trait is a type of another subtree gives that subtree an edge to `h` (an
    inherent method or a trait method on a lower module's value runs `h`'s code); a type of a file
    every module stands on gives every module that edge. A blanket `impl<T: Bound> Trait for T`
    counts its trait and its bounds alike, a second name of a type (a `type` alias, an import
    renamed by `as`) is read as the names it stands for, and a name written after `::` is the
    path's type, never the file's own of that name. A file under `src/<h>/` that invokes a macro
    (of any file, a file every module stands on among them) whose body holds the word `impl`
    (`impl_macros`) gives every module an edge to `h`: which type the invocation names is not
    read, and any type can be named. A file another subtree declares
    by `#[path]` (`borrowed`) counts for each module that declares it as well as its path's."""
    definers: dict[str, set[str]] = {}
    aliases: dict[str, set[str]] = {}
    codes = {path: rows_from_sources.code(text) for path, text in files.items() if path not in tests}
    for path, code in codes.items():
        for name in TYPE_NAME.findall(code):
            definers.setdefault(name, set()).add(top_of(path))
        for name, value in ALIAS.findall(code):
            aliases.setdefault(name, set()).update(re.findall(rf"\b({TYPE})", value))
        for statement in USE.findall(code):
            for value, name in RENAME.findall(statement):
                aliases.setdefault(name, set()).add(value)
    writers = impl_macros(codes)
    edges: dict[str, set[str]] = {}
    for path, code in sorted(codes.items()):
        homes = {top_of(path)} | (borrowed or {}).get(path, set())
        for home in sorted(homes & set(modules)):
            file_edges(code, home, writers, definers, aliases, modules, edges)
    return edges


def file_edges(code: str, home: str, writers: set[str], definers: dict[str, set[str]], aliases: dict[str, set[str]],
               modules: dict[str, Any], edges: dict[str, set[str]]) -> None:
    """The edges one file's `impl`s give, counted for the module `home` (`impl_edges`)."""
    if invokes(code, writers):
        for user in modules:
            if user != home:
                edges.setdefault(user, set()).add(home)
    # a type the file itself defines is that type, unless a path names the type: a file cannot
    # also import one of the name
    defined = set(TYPE_NAME.findall(code))
    for found in IMPL_HEAD.finditer(code):
        head = " ".join(found.group(1).split())
        generics = set()
        if head.startswith("<"):
            depth = 0
            for i, c in enumerate(head):
                depth += {"<": 1, ">": -1}.get(c, 0)
                if depth == 0:
                    generics = set(re.findall(rf"(?:^|[<,]\s*)({TYPE})", head[1:i]))
                    break
        names = set(re.findall(rf"\b({TYPE})", FOREIGN_PATH.sub(" ", head))) - generics
        local = defined - set(re.findall(rf"::\s*({TYPE})", head))
        todo = sorted(n for n in names if n not in local)
        while todo:
            for more in aliases.get(todo.pop(), set()) - names - generics:
                names.add(more)
                todo.append(more)
        if any(definers.get(n) == {home} or n in local for n in names):
            continue
        for n in names:
            for definer in definers.get(n, set()):
                for user in ([definer] if definer in modules else sorted(modules)):
                    if user != home:
                        edges.setdefault(user, set()).add(home)


def closure(modules: dict[str, Any], named: set[str]) -> set[str]:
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


TARGET_INCLUDE = re.compile(r'\binclude(?:_str|_bytes)?\s*!\s*\(\s*(?:concat\s*!\s*\(\s*)?"([^"\\]+)"\s*(\)|,)')


def target_includes(files: list[str], root: Path) -> list[str]:
    """The paths a target's own files read into its build by `include!`, `include_str!` or
    `include_bytes!`, relative to the repository: a literal names its file; a `concat!` that
    opens with a literal folder (`concat!("../vectors/", $file)`) names that folder, written
    with its closing `/`, every file under it counting; an include whose path opens with no
    literal names `""`, so every path counts."""
    out: list[str] = []
    for rel in files:
        code = affected.TOKEN.sub(lambda m: "" if m.group(0).startswith("/") else m.group(0), (root / rel).read_text(encoding="utf-8"))
        for found in INCLUDE_ANY.finditer(code):
            literal = TARGET_INCLUDE.match(code, found.start())
            if literal is None:
                out.append("")
                continue
            path = os.path.normpath(str(Path(rel).parent / literal.group(1)))
            folder = literal.group(2) == "," and literal.group(1).endswith("/")
            out.append(path + "/" if folder else path if literal.group(2) == ")" else str(Path(path).parent) + "/")
    return sorted(set(out))


def named_modules(text: str, modules: dict[str, Any], exported: dict[str, str], root: Path) -> tuple[set[str], str | None]:
    """The crate modules a fuzz target's code (comments out, literals emptied) names, read as a
    test binary's row reads them (`affected_tests.used_modules`: a `bsv_rs::<m>` path, a root
    re-export named through the crate, an item of a `bsv_rs::{...}` group, the crate under an
    alias), and the reason it names more than that reading can tell, when it does: a glob, the
    crate named bare (`use bsv_rs;`, `bsv_rs ::` spaced), or a name after `bsv_rs::` that is no
    module, no root re-export and no file every module stands on. With a reason, the caller
    takes every module."""
    named = {m for m in affected.used_modules(text, modules, exported) if m in modules}
    crates = {"bsv_rs", *re.findall(r"\bbsv_rs\s+as\s+([a-z_]\w*)", text)}
    for crate in sorted(crates):
        c = re.escape(crate)
        if re.search(rf"\b{c}::\*", text) or any("*" in body for body in affected.crate_groups(text, crate)):
            return named, f"it imports every name of `{crate}::` by a glob"
        bare = r"\bbsv_rs\b(?!::)(?!\s+as\b)" if crate == "bsv_rs" else rf"\b{c}\s+::"
        if re.search(bare, text):
            return named, f"it names `{crate}` where no module can be read after it"
        heads = re.findall(rf"\b{c}::([A-Za-z_]\w*)", text)
        for body in affected.crate_groups(text, crate):
            heads += affected.group_heads(body)
        for head in heads:
            below = head not in modules and ((root / "src" / head).is_dir() or (root / "src" / f"{head}.rs").is_file())
            if head not in modules and head not in exported and not below:
                return named, f"it names `{crate}::{head}`, which is no module, no root re-export and no file every module stands on"
    return named, None


def source_files(root: Path) -> dict[str, str]:
    """Every `.rs` file under `src/`, by its path from the root, with its text."""
    return {p.relative_to(root).as_posix(): p.read_text(encoding="utf-8", errors="replace")
            for p in sorted((root / "src").rglob("*.rs"))}


def top_of(path: str) -> str:
    """The top-level name under `src/` a path stands in: `src/x/..` and `src/x.rs` are `x`."""
    return path[len("src/") :].split("/", 1)[0].removesuffix(".rs")


INCLUDE_LITERAL = re.compile(r'\binclude(?:_str|_bytes)?\s*!\s*\(\s*"([^"\\]+)"\s*\)')
INCLUDE_ANY = re.compile(r"\binclude(?:_str|_bytes)?\s*!")
DOC_INCLUDE = re.compile(r'\bdoc\s*=\s*include_str\s*!\s*\(\s*"[^"\\]+"\s*\)')


def borrowed_files(files: dict[str, str], tests: set[str]) -> tuple[dict[str, set[str]], list[str]]:
    """The files the build reads into a top-level name other than the one their path stands in:
    a `#[path]` declaration that reaches into another subtree, and a file an `include!`,
    `include_str!` or `include_bytes!` reads (outside a `#[doc = ...]`, which is no code), each
    to the names that read it; beside them each read whose path is no literal. Unit-test files
    (`tests`) are left out: the build of a fuzz target reads none."""
    out: dict[str, set[str]] = {}
    problems: list[str] = []
    for path, text in sorted(files.items()):
        if path in tests:
            continue
        home = top_of(path)
        if path == "src/lib.rs":
            # the crate root declares each top-level name in its own subtree; a `#[path]` there
            # could place one anywhere, which this does not follow
            if re.search(r"#\[\s*path\b", rows_from_sources.code(text)):
                problems.append(f"{path} declares a module by `#[path]`")
        elif "path" in text:
            # without a `#[path]` a declaration names a file under the declaring file's own folder;
            # a `#[path]` in a form the declarations' reading does not follow is not followed here
            plain = sum(1 for line in text.splitlines() if speed_stage1.PATH_ATTRIBUTE.match(line))
            if plain != len(re.findall(r"#\[\s*path\b", rows_from_sources.code(text))):
                problems.append(f"{path} declares a module by a `#[path]` this does not read")
            for child, test in speed_stage1.declared_modules(path, text):
                if not test and child in files and top_of(child) != home:
                    out.setdefault(child, set()).add(home)
        if not INCLUDE_ANY.search(text):
            continue
        test_lines = speed_stage1.uncounted_lines(text)
        code = affected.TOKEN.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)) if m.group(0).startswith("/") else m.group(0), text)
        code = DOC_INCLUDE.sub(lambda m: " " * len(m.group(0)), code)
        for found in INCLUDE_ANY.finditer(code):
            line = code.count("\n", 0, found.start()) + 1
            if line in test_lines:
                continue
            literal = INCLUDE_LITERAL.match(code, found.start())
            if literal is None:
                problems.append(f"{path}:{line} includes a file named by no literal")
                continue
            out.setdefault(os.path.normpath(str(Path(path).parent / literal.group(1))), set()).add(home)
    return out, problems


def reach_rule(targets: list[str], root: Path) -> dict[str, Any]:
    """What the reach rule reads from the tree at `root`: the modules (`manifest_modules`), each
    target's own files and the modules it can run (`named_modules` closed over `module_graph`),
    the targets whose names could not all be read (with every module), the unit-test files, the
    borrowed files, and each reason the graph or a read could not be made whole."""
    fuzz_dir = root / "fuzz" / "fuzz_targets"
    manifest = manifest_modules((root / "Cargo.toml").read_text(encoding="utf-8"), root)
    exported = affected.reexports(root)
    files = source_files(root)
    tests = speed_stage1.uncounted_files(files)
    borrowed, unread = borrowed_files(files, tests)
    graph, problems = module_graph(root, manifest, exported, borrowed)
    for user, used in impl_edges(files, tests, manifest, borrowed).items():
        graph[user] |= used
    own = {t: target_files(t, fuzz_dir) if (fuzz_dir / f"{t}.rs").is_file() else [] for t in targets}
    reads = {t: target_includes(own[t], root) for t in targets}
    reach: dict[str, set[str]] = {}
    unknown: dict[str, str] = {}
    for t in targets:
        if not (fuzz_dir / f"{t}.rs").is_file():
            unknown[t] = f"{t}'s source is not in this tree, so every module counts as its"
            reach[t] = set(manifest)
            continue
        text = "\n".join(rows_from_sources.code((root / rel).read_text(encoding="utf-8")) for rel in own[t])
        named, why = named_modules(text, manifest, exported, root)
        if why:
            unknown[t] = f"{t}'s modules cannot all be read ({why}), so every module counts as its"
            named = set(manifest)
        reach[t] = closure(graph, named)
    return {"modules": manifest, "graph": graph, "own": own, "reads": reads, "reach": reach, "unknown": unknown,
            "tests": tests, "borrowed": borrowed, "problems": problems + unread}


def reach_by_path(paths: list[str], targets: list[str], root: Path) -> dict[str, dict[str, str]]:
    """The targets the changed `paths` can reach by the code each target can run, each with the
    paths (or the reason) that reach it. A target's modules are the ones its own files name
    (`named_modules`) and every module those can run (`module_graph`, closed by `closure`).

    - a path of `EVERY_TARGET` or under `EVERY_TARGET_UNDER` other than a target's own corpus,
      a path under `NO_TARGET_UNDER` or a document reaches every target; a target's own file
      (`target_files`: its source and each file its module declarations reach, by `#[path]` too,
      inside `fuzz/` or outside it) or its corpus folder reaches that target, and so does a file
      its own files include (`target_includes`); a path under `NO_TARGET_UNDER` reaches no other;
    - a unit-test file under `src/` (declared under `cfg(test)`, `speed_stage1.uncounted_files`,
      held so by `tests/arch_src_files_declared_1187.rs`) and a document under `src/` reach none;
    - a file the build reads into another subtree (`borrowed_files`) reaches the targets of the
      modules that read it, and every target when a file every module stands on reads it;
    - a file of a module (`src/<module>/...` or `src/<module>.rs`) reaches every target whose
      modules hold it; any other file under `src/` (the crate root, `src/util/`, `src/error.rs`)
      is one every module stands on, so it reaches every target;
    - nothing else reaches a target (documents, tests, benches, workflows).

    When the module graph, a target's names or a read of a file cannot be made, every path
    that would reach some target reaches every target, its reason named."""
    rule = reach_rule(targets, root)
    manifest, own, reach, unknown = rule["modules"], rule["own"], rule["reach"], rule["unknown"]
    problems, tests, borrowed = rule["problems"], rule["tests"], rule["borrowed"]
    chosen: dict[str, dict[str, str]] = {}

    def add(target: str, path: str, reason: str | None = None) -> None:
        chosen.setdefault(target, {}).setdefault(path, reason or path)

    def every(path: str, reason: str) -> None:
        for t in targets:
            add(t, path, reason)

    for path in paths:
        # a target's own file reaches it wherever the file lives: one it declares by `#[path]`
        # from outside `fuzz/` (`target_files`) is no file of the fuzz crate's folder
        holders = [t for t in targets if path in own[t]]
        for t in holders:
            add(t, path)
        for t in targets:
            if any(path == read or (read.endswith("/") and path.startswith(read)) or not read for read in rule["reads"][t]):
                add(t, path)
        corpus = [t for t in targets if path.startswith(f"fuzz/corpus/{t}/")]
        if corpus:
            add(corpus[0], path)
            continue
        if path.startswith(NO_TARGET_UNDER):
            continue
        if path in EVERY_TARGET or (path.startswith(EVERY_TARGET_UNDER) and not path.endswith(".md")):
            if not holders:
                every(path, path)
            continue
        homes = borrowed.get(path, set())
        if not path.startswith("src/") and not homes:
            continue
        if path in tests or (path.endswith(".md") and not homes):
            continue
        if problems:
            every(path, f"{path}: {problems[0]}, so every target runs")
            continue
        module = top_of(path) if path.startswith("src/") else None
        users = homes | ({module} if module else set())
        if not users <= set(manifest):
            every(path, path)
            continue
        for t in targets:
            if users & reach[t]:
                add(t, path, f"{path} ({unknown[t]})" if t in unknown else path)
    return {t: chosen[t] for t in targets if t in chosen}


def select_targets(paths: list[str], targets: list[str], root: Path) -> dict[str, list[str]]:
    """The targets the changed `paths` reach by the reach rule (`reach_by_path`), each with its
    reasons, in the order the paths came."""
    return {t: list(reasons.values()) for t, reasons in reach_by_path(paths, targets, root).items()}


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
# except a target's own corpus folder, which reaches that target alone, and a path under
# `NO_TARGET_UNDER`, which reaches none.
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

# The folders under `fuzz/` no target's build reads: `fuzz/corpus-gen/`, the generator of the
# seeds, a package of its own workspace that no target depends on. The seeds it writes stand
# under `fuzz/corpus/<target>/` and reach their own target. Proved by the compiler: for each
# feature set of the nightly (`shipped`, `a8`, `numbers`), every target's build names its files
# in its dep-info, and none names a file under the folder:
#   RUSTFLAGS="--cfg fuzzing -C debug-assertions=off" cargo +<the nightly's toolchain> check \
#     --manifest-path fuzz/Cargo.toml --bins --features <set>
#   find "$CARGO_TARGET_DIR" -name '*.d' -print0 | xargs -0 grep -l corpus-gen   # prints nothing
# A target whose own files include a file there (`target_includes`) is still reached by it.
NO_TARGET_UNDER = ("fuzz/corpus-gen/",)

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
    paths: list[str],
    settings: dict[str, Any],
    lists: dict[str, dict[str, list[str] | str]],
    reach: dict[str, dict[str, str]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The fuzz targets to run and the ones left out, each with its reasons. The compiler's lists
    select a target unless the compiler builds the same library for it on A and on B: its build
    set's list made on both sides, the two lists equal, no changed path in them, no file in them
    outside the tree, and no changed path that reaches every build (`EVERY_TARGET`,
    `EVERY_TARGET_UNDER` but `NO_TARGET_UNDER`). A list not made on either side, or a target whose set has no list,
    selects every target.

    With `reach` (`reach_by_path`, the paths that can reach each target by the code it runs),
    a target the lists select runs only when the reach rule selects it too: a reason of the
    lists that is a changed path (in the list, moved between the lists, a path of every build,
    its corpus) stands only when that path reaches the target by `reach`; any other reason of
    the lists (a list not made, a file outside the tree, a list moved by an entry that is no
    changed path) runs the target whatever `reach` says. `reach` None is a reach rule that could
    not be computed: the lists alone decide. Each target left out names the rule that left it
    out."""
    targets = settings["targets"]
    every: list[tuple[str | None, str]] = []
    for path in paths:
        if path in EVERY_TARGET:
            every.append((path, f"{path} reaches the build of every target"))
        elif path.startswith(EVERY_TARGET_UNDER) and not path.startswith(NO_TARGET_UNDER):
            parts = path.split("/")
            if not (len(parts) > 3 and parts[1] == "corpus" and parts[2] in targets):
                every.append((path, f"{path} reaches the build of every target"))
    for side, name in (("base", "A"), ("head", "B")):
        for key, got in sorted(lists.get(side, {}).items()):
            if isinstance(got, str):
                every.append((None, f"the list of {key} could not be made on {name} ({got}), so every target runs"))
    for target in targets:
        key = set_key(*target_set(settings, target))
        for side, name in (("base", "A"), ("head", "B")):
            if key not in lists.get(side, {}):
                every.append((None, f"{target}'s set {key} has no list on {name}, so every target runs"))
    changed = set(paths)
    chosen: list[dict[str, Any]] = []
    left: list[dict[str, Any]] = []
    for target in targets:
        sanitizer, features = target_set(settings, target)
        key = set_key(sanitizer, features)
        entry: dict[str, Any] = {"target": target, "sanitizer": sanitizer, "features": features}
        reasons: list[tuple[str | None, str]] = list(every)
        reasons += [(p, f"{p} is its own corpus") for p in paths if p.startswith(f"fuzz/corpus/{target}/")]
        if not any(path is None for path, _ in every):
            a, b = set(lists["base"][key]), set(lists["head"][key])
            outside = sorted(f for f in a | b if f.startswith("/"))
            if outside:
                reasons.append((None, f"the list of {key} names a file outside the tree ({outside[0]})"))
            moved = sorted(a ^ b)
            if moved:
                text = f"the list of {key} differs between A and B ({', '.join(moved[:3])})"
                reasons += [(f, text) for f in moved if f in changed]
                if any(f not in changed for f in moved):
                    reasons.append((None, text))
            reasons += [(p, f"{p} is in the list of {key}") for p in paths if p in a | b]
        if not reasons:
            entry["reason"] = (f"left out by the compiler's lists: the library is the same on A and B for this set "
                               f"({key}) and no changed file is in its list")
            left.append(entry)
            continue
        if reach is not None:
            reached = reach.get(target, {})
            kept = [(p, r) for p, r in reasons if p is None or p in reached]
            if not kept:
                lists_said = sorted({p for p, _ in reasons if p is not None})
                entry["reason"] = (f"left out by the reach rule: the compiler's lists select it ({', '.join(lists_said[:3])}), "
                                   f"but no changed path can reach the code it runs")
                left.append(entry)
                continue
            reasons = kept
            entry["reached_by"] = list(dict.fromkeys(r for _, r in reasons))[:4]
            via = sorted({reached[p] for p, _ in reasons if p is not None})
            if via:
                entry["reached_by"].append(f"the reach rule selects it too ({'; '.join(via[:3])})")
        else:
            entry["reached_by"] = list(dict.fromkeys(r for _, r in reasons))[:5]
        chosen.append(entry)
    return chosen, left


def reach_of_pair(paths: list[str], targets: list[str], trees: dict[str, Path]) -> tuple[dict[str, dict[str, str]] | None, str]:
    """The reach rule over both commits (`reach_by_path` on A's tree and on B's, joined: a
    target runs when a changed path can reach the code it runs on either side), or None with
    the reason it could not be computed on a side (a tree without the crate's manifest or its
    sources, or a read that failed), when the lists alone decide."""
    out: dict[str, dict[str, str]] = {}
    for side, tree in trees.items():
        name = "A" if side == "base" else "B"
        if not (tree / "Cargo.toml").is_file() or not (tree / "src").is_dir():
            return None, f"the reach rule could not be computed on {name} (its tree holds no crate), so the compiler's lists alone decide"
        try:
            got = reach_by_path(paths, targets, tree)
        except (OSError, UnicodeDecodeError, ValueError) as error:
            return None, f"the reach rule could not be computed on {name} ({error}), so the compiler's lists alone decide"
        for target, reasons in got.items():
            for path, reason in reasons.items():
                out.setdefault(target, {}).setdefault(path, reason)
    return out, "the reach rule was computed on A and on B"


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
    reach, reach_note = reach_of_pair(paths, settings["targets"], {"base": base_tree, "head": root})
    print(reach_note, file=sys.stderr)
    matrix, left = select_by_lists(paths, settings, lists, reach)
    shard_of = fuzz_shards(settings, REPLAY_SHARDS)
    for entry in matrix:
        entry["shard"] = shard_of[(entry["sanitizer"], entry["features"])]
    return {
        "base": base,
        "head": head,
        "paths": paths,
        "fuzz": matrix,
        "fuzz_left_out": left,
        "fuzz_reach": reach_note,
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
    if args.attempt < 1:
        print(f"speed_guards: the attempt {args.attempt} is no run attempt (1 and up)", file=sys.stderr)
        return 2
    cell: dict[str, Any] = {
        "guard": args.guard, "side": args.side, "sha": args.sha, "outcome": args.outcome, "attempt": args.attempt,
    }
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


def attempt_of(cell: dict[str, Any]) -> int | None:
    """The run attempt a cell was written in (`github.run_attempt`), or None when it names none."""
    attempt = cell.get("attempt")
    return attempt if type(attempt) is int and attempt >= 1 else None


def newest(matches: list[dict[str, Any]], attempt: int, result: str) -> dict[str, Any] | None:
    """Of the cells of one guard, side and target, the one of the highest run attempt: a re-run
    of a run's failed jobs uploads a cell of its own beside the earlier attempt's, and a cell not
    re-run keeps its earlier attempt's. `attempt` is the verdict's own run attempt and `result`
    what the guard's job ended in that attempt (`needs.<job>.result`). Fail closed: a cell naming
    no attempt reads `no attempt`, a cell of an attempt after the verdict's is red, of two cells
    of the highest attempt one not `success` is the one read, and a cell of an earlier attempt is
    read only where the guard's job ended `success` in the verdict's attempt: a job that ran in it
    and did not succeed may have ended with no cell (its upload failed, its runner was lost), and
    its earlier attempt's cell says nothing of that end."""
    if not matches:
        return None
    if any(attempt_of(cell) is None for cell in matches):
        return {"outcome": "no attempt"}
    top = max(attempt_of(cell) or 0 for cell in matches)
    last = [cell for cell in matches if attempt_of(cell) == top]
    cell = next((cell for cell in last if cell["outcome"] != "success"), last[0])
    if top > attempt:
        return {"outcome": f"a cell of attempt {top}, after this run's attempt {attempt}"}
    if top < attempt and result != "success":
        return {"outcome": f"no cell of attempt {attempt}, where its job ended {result} "
                           f"(attempt {top}'s cell: {cell['outcome']})"}
    return cell


def judge(plan: dict[str, Any], cells: list[dict[str, Any]], rows: list[str], attempt: int,
          results: dict[str, str]) -> dict[str, Any]:
    """Each guard's verdict from its cells, each the cell of the highest run attempt (`newest`,
    with the verdict's `attempt` and each guard's job's `results` in it): `pass` when every cell
    it needs on B is there and reads `success`, `fail` otherwise, with the reason."""

    def find(guard: str, side: str, target: str | None = None) -> dict[str, Any] | None:
        return newest([
            cell for cell in cells
            if cell["guard"] == guard and cell["side"] == side and cell.get("target") == target
        ], attempt, results[guard])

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
    if args.attempt < 1:
        print(f"speed_guards: the attempt {args.attempt} is no run attempt (1 and up)", file=sys.stderr)
        return 2
    results: dict[str, str] = {}
    for item in args.result or []:
        guard, sep, value = item.partition("=")
        if guard not in GUARDS or not sep or not value or guard in results:
            print(f"speed_guards: --result {item!r} is no guard's one result (<guard>=<result>)", file=sys.stderr)
            return 2
        results[guard] = value
    if sorted(results) != sorted(GUARDS):
        print(f"speed_guards: no --result for {', '.join(g for g in GUARDS if g not in results)}", file=sys.stderr)
        return 2
    result = judge(plan, read_cells(Path(args.cells)), rows, args.attempt, results)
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
    cell.add_argument("--attempt", required=True, type=int, help="the run attempt the cell is written in (`github.run_attempt`)")
    cell.set_defaults(func=cmd_cell)

    verdict = sub.add_parser("verdict")
    verdict.add_argument("--cells", required=True)
    verdict.add_argument("--plan", required=True)
    verdict.add_argument("--rows", default="")
    verdict.add_argument("--attempt", required=True, type=int, help="the verdict's own run attempt (`github.run_attempt`)")
    verdict.add_argument("--result", action="append",
                         help="<guard>=<result>, each guard's job's result in that attempt (`needs.<job>.result`)")
    verdict.add_argument("--output", required=True, type=cli_paths.output_text)
    verdict.set_defaults(func=cmd_verdict)

    args = parser.parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    sys.exit(main())

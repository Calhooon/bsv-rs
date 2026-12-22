# Code-health ratchets

> **The ratchet, the proofs and their workflow are gone.** Of this page the mutation floors
> stand, judged by the nightly from `docs/ratchets/tree.json`. What each event runs is
> `docs/RULES.md`, rule 18.

The ratchet step of the `lint` job in [.github/workflows/ci.yml](../.github/workflows/ci.yml)
measures the library twice, at the change and at its base, and refuses any
total that rises: `tools/ratchet/run --check --base BASE`. No file holds a
counted number, so two changes that each lower a counter never edit the same
line. A counter only falls, as before; what moved is where a fall is read: in
the step's log and in the `lint` job's summary (a table of each counter at the
base and here, with the change), no longer in the pull request's diff.

## What the check refuses

- **A total that rises.** Each of the nine counters, summed over the
  modules (the duplicate counter with its cross-module part), against the same
  total measured at the base: `against the base BASE: pedantic_allowed: 238 >
  237 (+1)`. A count moved from one module to another is no rise; a fall is
  printed (`pedantic_allowed: 238 at the base BASE, 237 here (-1)`) and passes
  (`tools/ratchet/src/run_tests.rs`: `a_rise_of_each_counter_in_one_module_fails_against_the_base`,
  `a_count_moved_between_modules_passes_and_a_higher_total_fails`,
  `a_fall_passes_and_is_printed_with_no_file_written`).
- **A site of a hard limit.** `files_over_800`, `unwrap_expect_no_allowance`,
  `functions_over_60`, `cognitive_complexity_over_25`, `missing_docs` and
  `pedantic_no_allowance` stand at their target of 0
  (the list `HARD_LIMITS` in `tools/ratchet/src/model.rs`): any site fails,
  with or without a base, named by its path and line, and a function by its
  name and length too
  (`a_site_of_each_hard_limit_fails_whatever_the_base_holds`,
  `a_61_line_function_fails_whatever_the_base_holds`).
- **A duplicate window above the ceiling.** `duplicate_windows_40` is held at or
  under the `duplicate_windows_40_ceiling` that `docs/ratchets/tree.json`
  records, the count measured after the last cut of #1328, with or without a
  base; a file that records none fails, and so does a ceiling above the base's
  (above the base's own count, where the base records no ceiling): it may only
  fall
  (`the_duplicate_ceiling_only_falls_and_no_count_passes_it_1332`,
  `a_window_above_the_ceiling_or_a_ceiling_raised_or_removed_fails_1332`).
- **A mutation floor lowered or removed** against the base's
  (`a_mutation_floor_lowered_or_removed_fails_and_a_raised_one_passes`), and a
  floors file out of its form at the head (below).

Every run measures a change against the commit it stands on: a pull request
against the first parent of the merge commit it is tested as, a group of the
merge queue against the commit the queue built its entry on (the event's
`merge_group.base_sha`, the entry ahead or `main`'s tip), a push against its
previous tip, and a pull request or a group whose base cannot be read fails,
while a run with no parent to read (a dispatch, the schedule, a tag's call, a
new branch) judges the hard limits, the duplicate ceiling and the floors' form
alone
(`tests/arch_ci_ratchet_base_1676.rs`). The group's run decides, so no counter
rises between the commit a change was tested on and the one it lands on.

Every counter is measured exactly on every host the gate runs on: the source
counters read the text, and the compiler counters read the library at Rust
1.95.0, built for a 64-bit host (CI's Linux and a developer's macOS read the
same counts); a 32-bit host would compile other code under its `cfg`, so the
tool refuses to measure the compiler counters there. Each commit is measured
with the `tools/ratchet/library.Cargo.lock` it holds, so a base from before a
dependency moved builds as it did then
(`a_commit_is_measured_with_the_library_lock_it_holds`).

## The measurement, by module

`tools/ratchet/run` prints one JSON measurement: a part for the tree and one
for each top-level module of `src/`. A module is a directory directly under
`src/` (`auth`, `wallet`, ...), and `crate` holds the files directly in `src/`
(`crate` is a keyword, so no module directory can take the name). Every count
goes to the module of the file it is found in: a source counter by the file the
walk reads, a compiler counter by the file of the diagnostic's primary site (a
diagnostic at no file under `src/` stops the measurement, naming the file).

The duplicate counter is split by an exact identity. A 40-token window that
occurs `k_m` times in module `m`, over `M` modules, adds `(sum of k_m) - 1` to
the tree's count, and that is `sum of (k_m - 1)`, each module's part, plus
`M - 1`, the tree's `duplicate_windows_40_across_modules`. The tool checks on
every measurement that the parts sum to the count the windows give
(`a_split_whose_parts_do_not_sum_to_the_windows_count_is_refused`).

## Run

The Rust binary is a separate crate at
`tools/ratchet/Cargo.toml`, outside the library's
workspace, run by `tools/ratchet/run`.

```sh
export CARGO_TARGET_DIR="$HOME/bsv/targets/ratchet"
mkdir -p "$CARGO_TARGET_DIR"
# Set TMPDIR to an existing external scratch directory if it is not set.
tools/ratchet/run                          # one JSON measurement on stdout; progress on stderr
tools/ratchet/run --check --base origin/main   # what CI runs: exit 1 on a rise, a hard limit's site, a window above the ceiling, a raised ceiling or a lowered floor, exit 2 for tool errors
tools/ratchet/run --check --base B --summary FILE  # also append the table to FILE
tools/ratchet/run --check                  # the hard limits, the duplicate ceiling and the floors' form alone
tools/ratchet/run --revision COMMIT        # measure a commit instead of the working tree
tools/ratchet/run --details DIR            # also write the sites behind each counter
```

`--details DIR` (any mode) writes one JSON file per counter into `DIR`, which
must be outside the checkout and is refused when it begins with `-` (a flag is
no directory to write): `pedantic_no_allowance.json`, `pedantic_allowed.json`,
`cognitive_complexity_over_25.json` and `missing_docs.json` (each diagnostic's
lint, file, line, column and message), `functions_over_60.json` (path, name,
line, lines), `unwrap_expect_no_allowance.json` and
`unwrap_expect_allowed.json` (path, line, call),
`duplicate_windows_40.json` (each excess window's path and line, and its
earliest occurrence's) and `files_over_800.json` (path, lines). They are
collected by the walks that count, never feed a count, and each list's length
is compared with its counter before anything is written (a difference is exit
2) (`the_details_list_every_counted_site_and_move_no_count`). A line number is
where the site stood in that tree; compare two trees by (lint, file) cells, as
P2 does, never by line.

The runner uses Rust **1.95.0**, its Clippy and rustdoc, and the tool's
committed Cargo.lock. It builds the library from a temporary copy outside the
checkout; library compiler output stays in `ratchet-library/` under the
external target directory. Ordinary measurement reads the tracked and
untracked, nonignored source files, uncommitted edits included; `--revision`
and the base use `git archive`. Set `TMPDIR` (or `RUNNER_TEMP`) and
`CARGO_TARGET_DIR` outside the checkout: the runner refuses build output inside
it. Dependency downloads are reads from the registry; no library code is run by
measurement, and no wallet or network service is called.

A toolchain, method, exemption or dependency-lock change needs an explicit
review of the census it moves. The census of 2026-12-05 (each counter by
module, the 56 pedantic lints by name with a proposed verdict, the duplicate
runs) is [census/health-2026-12-05.md](census/health-2026-12-05.md).

## The proofs for a lint slice or a function cut (#1187)

P2 and P3 are scripts under `.github/scripts` with their tests
(`test_proof_*.py`: planted faults they must refuse, honest changes they must
pass), run on every pull request by `checks (scripts' tests)`, under the required `checks`. Among them
`test_proof_paths_to_write.py` holds every script under `.github/scripts` and
`tools` that is told where to write: each answers `--help` and `-h` with its
usage and writes nothing, and refuses a path to write that begins with `-`
(`cli_paths.py`), so no flag is ever taken for an output file, and
`test_proof_workflow_lines_start.py` reads every workflow line that runs a
script with `python3` and starts that script with the line's own interpreter
options from an empty folder, and every script under `-I -B` (the isolated
mode leaves a script's folder off the import path, so a script that imports
a module beside it puts its own file's folder ahead of every other); the extraction
check is the tool `tools/extract-check` (#1317), its own crate and lockfile,
whose format, lints and tests the lint job's ratchet step runs. The `proof` job
of `proof.yml` runs them on a pull request
whose labels ask (`lint`: P2 and P3; `cut`: P3, with the cut's two kinds
`moved-to-helper` and `new-function`, and the extraction check), reads the
body's `Proof-lints:` and `Proof-mutant-kinds:` lines, prints which ran and is
green when no label asks. A label added or removed starts the job only when it
is `lint` or `cut` (the job's condition; the trigger cannot filter by a label's
name), and a run for any other label takes a concurrency group of its own, so it
cancels no proof in progress (`test_proof_plan.py`, `TheWorkflowsEvents`). No
branch protection requires it, and the two labels must exist on the repository
before the job is used. By hand:

```sh
tools/ratchet/run --revision BASE --details "$D/base"; tools/ratchet/run --details "$D/head"
python3 -B .github/scripts/proof_lint_cells.py "$D/base" "$D/head" --declare LINT,LINT --files $(git diff --name-only BASE)  # P2
# a declared lint outside the pedantic group (`--outside` names it): one Clippy run a tree, each with
# tools/ratchet/library.Cargo.lock copied in as its Cargo.lock and the crate's own artifacts cleaned
# first (the two trees share one unit hash: without it the second run replays the first one's sites);
# in the folder the ratchet built the library in (set for these two lines alone), each run compiles
# this crate alone
( export CARGO_TARGET_DIR="$CARGO_TARGET_DIR/ratchet-library" CARGO_INCREMENTAL=0
(cd BASE_WORKTREE && cargo +1.95.0 clean -p bsv-rs && cargo +1.95.0 clippy --lib --all-features --message-format=json -- --cap-lints warn -W clippy::LINT) > "$D/c-base"
cargo +1.95.0 clean -p bsv-rs; cargo +1.95.0 clippy --lib --all-features --message-format=json -- --cap-lints warn -W clippy::LINT > "$D/c-head" )
python3 -B .github/scripts/proof_lint_cells.py "$D/base" "$D/head" --declare LINT --clippy "$D/c-base" "$D/c-head" --files $(git diff --name-only BASE)  # P2
(cd BASE_WORKTREE && cargo mutants --list) > "$D/m-base"; cargo mutants --list > "$D/m-head"
python3 -B .github/scripts/proof_mutant_listing.py "$D/m-base" "$D/m-head" --declare KIND --files $(git diff --name-only BASE)  # P3
cargo run --locked --manifest-path tools/extract-check/Cargo.toml -- --base BASE --head HEAD   # the extraction check
```

P2 holds one rule for every declared lint: in the files the change touches
(`--files`, the list P3 takes) its sites reach zero, in every other file they
may not rise, and what stands there is reported, not refused, so a slice that
rewrites one module group passes while the other groups still carry the lint.
P2 counts a lint outside the pedantic group and the complexity bound (a
restriction lint such as `indexing_slicing`) only from such runs: without them
a declaration of it is refused as a lint with no site at the base. A run warns
the lint and honours the source's allowances, so a site kept with its reasoned
`#[allow]` is no site, and `--cap-lints warn` keeps a file that denies the lint
from stopping the run. What each does not prove is in its header: P2 no
behaviour and no site's line; P3 no expression's meaning (two rewrites with one listing) and no kill,
and it has no kind for a function moved to another file. P3 reads a mutant's
text with its position, its lifetime names and a number literal's `_`
separators dropped, so `0xffff_ffff` and `0xffffffff` are one listing line,
and `&'a str` and `&str` are one; no part of that reading changes an operator
(`&`, `&&` and `&=` among them) or the ` in ` before a mutant's function.

The extraction check, by hand (ten lines):

1. `--base` and `--head` are commits; `--file PATH` judges one file; `--guard NAME` adds a guard type or method.
2. For every function whose body differs, it puts each function the head adds back at its call and compares the result with the base's body as token trees (comments and layout aside).
3. It puts a call back only in the shapes its header (`tools/extract-check/src/lib.rs`) lists: plain arguments bound to parameters of their own names, a whole statement, one `let` or the tail, `?` only through the caller's own `Result` type (a type alias the module declares in the file written as the type it names), an `async` added function only where it is awaited at once in a caller that holds no guard, a `#[cfg(..)]` on an added function only when it is its caller's; every other shape is refused. Items a test build alone compiles are counted (`TESTS`, `added test items: N`; a test function is one under `#[test]` or an attribute the header names, any other attribute judged as code) and not judged; a `use` or a nested `fn` moved unchanged from a changed function's body to the module's level, and a private type alias added, are printed `NOTED` and read as no change, each under the conditions the header states.
4. Each function prints `PASS <place> (locals whose drop moved: ...; parameters passed by reference: ...; types the added functions' signatures write: ...; macros read as written: ...)` or `REFUSED (<place>: <reason>)`; any refusal, or no function judged, exits 1 (a `TESTS` or `NOTED` line never does). A refused cut is read by a person.
5. A PASS says that, its calls put back, the cut function's body is the old body token for token: the old statements in the old order. It is the old program unless one of the listed things changes what a token means; a reader judges each list.
6. It does not say when a local that now lives in an added function (a receiver taken by value among them) is dropped: each PASS lists those locals, and a reader checks any that holds a guard, a lock or a file the guard list does not name.
7. It does not compare a parameter's type with its argument's, nor a type the added function's signature writes with one the base inferred (an integer literal's width, an `as _`): a value passed by reference where the base used it in place, and every parameter type and the return type of an added function called in a `let`, are listed with the PASS (a tail or `?;` call's return type is compared with the caller's as written).
8. Macros are compared as written, not as expanded: every macro an added function calls, one inside another macro's or an attribute's tokens among them, is listed with the PASS by the path it is called by, and so is every attribute on its code the compiler does not read itself; a standard macro the tool knows is not listed when called by its name alone or after `std::`, `core::` or `alloc::`, unless the file defines or imports a macro of that name (a macro of that name brought by a glob import, by `#[macro_use]` or by a `macro_rules!` of another file in textual scope is not read: a test of the tool fails if a file under `src/` defines a `macro_rules!` of a standard name or carries a `#[macro_use]`). A generic or `impl Trait` added function is refused.
9. It judges the files under `src/` (another changed file is printed `NOT JUDGED`), one file at a time: a function moved to a new file is refused (a file added or removed whose inner attribute is `#![cfg(test)]` is counted as tests), and an added name that a glob import in another file now resolves to is not searched.
10. Its tests are the red corpus (`tests/corpus.rs`), the lists a PASS prints (`tests/lists.rs`), a test for each refusal the corpus does not reach (`tests/rules.rs`), the shapes read as no change with the near misses beside each that stay refused (`tests/shapes.rs`), the command over a Git repository of its own (`tests/cli.rs`) and a property test against a plain expansion of generated cuts (`tests/property.rs`); a test reaches every place in the tool that writes a refusal.

## Mutation floors (#602)

No run can measure a floor from a tree, so the ratchet keeps the floors in its
one record, `docs/ratchets/tree.json`, beside the duplicate counter's ceiling
(above) and nothing else (a counted number there is refused by name,
`the_head_file_holds_the_two_limits_alone_and_a_base_file_of_either_form_is_read`).
Its member `mutation_floors` holds the nightly mutation gate's floors outside the gate paths
(`docs/NIGHTLY.md`): a map from a file under `src/` to
`{"percent": N, "issue": URL}`, N the file's complete measured score rounded
down, each in that rule or the check stops. `--check --base` refuses a floor
lowered or removed against the base's (`mutation floor lowered: PATH: N% < M%
(-K; a floor is never lowered)`, `mutation floor removed: PATH was M% ...`); a
raised floor or a new entry passes
(`a_lowered_or_removed_mutation_floor_is_refused_602`).
The entries are written by `.github/scripts/mutants_record.py floors --write`
from a complete run's artifacts, which only raises.

The bootstrap baseline is measured from `origin/beta` at
`4e4b40c6ad3c71359384580347be888a699f6f8b` (the tip at landing: v0.8.2 plus
#116's `script` gate in `sighash.rs` and the k256 0.14 move of #125, which
between them add two lines to `sighash.rs`, nine to `p256.rs`, five duplicate
windows and two pedantic warnings against the v0.8.2 tree, and remove one
function over 60 lines), not inferred from the issue's earlier summary. In that tree five wordlist files had 2,061
lines and the other four data files were shorter; the bootstrap exempted all
nine by name, and #89 replaced them with text files the census does not read.
The issue's unwrap/expect total is a seed figure, not an expected fixture for
this scanner: comments and documentation examples are not executable calls
and do not contribute to the token census. Keep the measured output when it
differs from a text search.
No timestamp, absolute path or machine name appears in the JSON. Repeated
runs on the same tree and pinned tools produce the same bytes.

## What each counter means

All source counters inspect `.rs` files under `src/`, in sorted path order.
They exclude `tests/`, benches, examples and this measurement crate. The file
size counter includes inline test code, comments and blank lines because
those still contribute to the size of a file a reader must navigate.

| JSON counter | Measurement | Why it may only fall; the work that removes it |
| --- | --- | --- |
| `files_over_800` | Number of files with more than 800 physical lines; `--details` lists each `{path, lines}`. A final line without a newline counts. No path is exempt: the BIP-39 wordlists are `.txt` data since #89 and outside the census. | Large files obscure ownership and review. [#85](https://github.com/Calhooon/bsv-rs/issues/85), [#86](https://github.com/Calhooon/bsv-rs/issues/86) and #1187 split every file over 800 lines; the counter is a hard limit at 0 since #1332. |
| `unwrap_expect_no_allowance` | Spelled `.unwrap(...)`, `.expect(...)`, `Type::unwrap(...)` and `Type::expect(...)` calls, including turbofish calls and calls inside macro token bodies, that no allowance with its reason covers (below, "Allowances"). Rust tokens distinguish calls from comments, strings, fields and `unwrap_or`. | A panic cannot be recovered on the wasm host. A hard limit at 0 since #1332: a call the crate keeps states why beside it. |
| `unwrap_expect_allowed` | The same calls, each under an allowance of `clippy::unwrap_used` (an `unwrap`) or `clippy::expect_used` (an `expect`) that states its reason. | A kept call is a decided exception, and the list only shrinks: [#80](https://github.com/Calhooon/bsv-rs/issues/80)'s allowlist classifies them, and a new one rises against the base. |
| `functions_over_60` | Parsed free functions, impl methods and trait default methods whose body spans more than 60 physical lines, including its braces. Signatures and attributes are excluded. Closures and macro-generated functions are not counted as function declarations. | Shorter functions expose control flow and make tests more focused. #85, #86 and #1323 cut every function over 60 lines; the counter is a hard limit at 0 since #1332. |
| `cognitive_complexity_over_25` | Distinct root-library Clippy `cognitive_complexity` warnings, with `cognitive-complexity-threshold = 25`. | Excess branching makes the rules harder to review. Control-flow extractions should reduce this without changing evaluator behavior; #85 and #86 carry the relevant witnesses. A hard limit at 0 since #1332. |
| `missing_docs` | Distinct root-library `missing_docs` warnings from `cargo doc --no-deps --lib --all-features`, with `RUSTDOCFLAGS='--cap-lints allow --force-warn missing_docs'`. | A new public item needs a stated contract. A hard limit at 0 since #1332: a public-surface change must supply its docs. |
| `duplicate_windows_40` | Excess occurrences of identical sliding windows of 40 production Rust tokens, summed across files. For a window seen N times, count N minus 1; overlapping windows count and no window crosses a file boundary. FNV-1a hashes length-delimited UTF-8 token spellings into 64 bits; exact interned-token comparisons settle hash collisions. Identifiers and literal values are retained; whitespace, comments, doc attributes and `#[must_use]` attributes (with or without a message) are omitted, since an attribute that marks a result repeats no logic; every other attribute is a token, and a `must_use` written under `cfg_attr` or inside a macro's body is read as tokens too. | Repeated implementation drifts when a rule changes. Extract shared logic in a behavior-preserving change with witnesses; #85 and #86 can reduce their repeated blocks. This is a duplication signal, not a count of independent refactor opportunities. Held under a recorded ceiling since #1332 ("What the check refuses"). The count is split by module ("The measurement, by module"). |
| `pedantic_no_allowance` | Distinct root-library Clippy warnings emitted with `--cap-lints allow --force-warn clippy::pedantic --force-warn clippy::cognitive_complexity`, excluding the separately counted cognitive lint, that no allowance with its reason covers (below, "Allowances"). | `Cargo.toml` denies the pedantic group: a site the crate has not decided is a defect. A hard limit at 0 since #1332. |
| `pedantic_allowed` | The same warnings, each under an allowance that states its reason: a lint the table declines, or a local attribute. | A decided exception; the list only shrinks. Reduce warnings in focused changes; no blanket allow is a substitute for review. |

**Allowances** (#1332, `tools/ratchet/src/allowances.rs`). The pedantic and the
`unwrap`/`expect` counters are each split by whether a site stands under an
allowance that states its reason. An allowance is an `allow(..)` or
`expect(..)` attribute, plain or inside a `cfg_attr`, on the item, expression,
statement, field, variant, arm or parameter that holds the site (a crate
root's inner attribute covers every line of every file, outside each file's
own), or an `allow` entry of
`Cargo.toml`'s `[lints.clippy]`. An attribute states its reason by
`reason = ".."` with words in it; a table entry by a `#` comment with words in it on
the line above it. The innermost attribute naming the site's lint (for a pedantic site,
the lint or `clippy::pedantic`) decides. A pedantic site is also read by a
second Clippy run at the crate's own levels (`--cap-lints warn`, no forced
lint): a site that run reports has no allowance; a site it does not report
and no attribute names is under the table's entry for its lint, and has no
allowance when the table has none (a lint allowed by default) or the entry
has no comment above it. A site whose allowance this reading cannot see (an
attribute on a `mod name;` line, one a macro writes) is counted as having
none, so the reading's gap fails the check, never passes a site
(`a_pedantic_site_with_no_allowance_fails_1332`,
`an_allowance_with_no_reason_fails_1332`,
`a_seventh_kept_expect_rises_against_the_base_1332`). One exception: an
`unwrap` or `expect` call is read by its `allow` and `expect` attributes
alone, so an allowance under a `cfg_attr` whose condition is off in a build
is read as written, and a `warn`, `deny` or `forbid` of the lint, plain or
under a `cfg_attr`, is not read at all; Clippy's `-D warnings` runs,
under the table's `deny` of both lints, hold such a call in each build they
make.

No file is exempt by path. Until [#89](https://github.com/Calhooon/bsv-rs/issues/89)
the nine `src/compat/bip39/wordlists/<language>.rs` tables were; they are
`<language>.txt` files now, read by `include_str!`, and the census counts
`.rs` files only. The exemption went with them, so a future `.rs` file under
`wordlists/` counts like any other.

The token and function counters omit items with `#[test]` and code whose
`#[cfg(...)]` cannot hold with `test = false`. This includes nested test
modules and `all(test, ...)`. An `any(test, feature = "...")` item can be
production code, so it remains counted. Out-of-line test modules are followed
through the module graph and excluded only when not also referenced by a
production module. Test-only expressions, local bindings and match arms are
also omitted. Ordinary `#[allow(...)]` attributes do not exempt token counts.

This is a syntactic census: method names are not type-resolved and macros are
not expanded. Macro token bodies contribute call spellings and duplication;
test conditions created inside a macro are not interpreted. All feature
branches contribute to the source census. Compiler counters instead measure
the native library with all features enabled, not tests or dependencies.
The measured lints are forced warnings, so source-level lint allows cannot
hide them. Other lints are capped to allow in this measurement pass; the
ordinary Clippy step of CI's `lint` job still enforces the library's lint policy. Using
`-A warnings -W ...` would incorrectly suppress the wanted warnings too.
A warning is
deduplicated by lint code, primary locations and diagnostic message, so a
Cargo diagnostic replay cannot inflate it. A compiler failure or malformed
diagnostic stream is an error, never an empty warning count.

## Proof and the six lane tests

The `independent tool tests` check exclusions,
threshold boundaries, duplicate-window accounting, diagnostic scoping,
the comparison with the base and each independent counter's rejection. Run them with:

```sh
cargo +1.95.0 test --locked --manifest-path tools/ratchet/Cargo.toml
cargo +1.95.0 clippy --locked --manifest-path tools/ratchet/Cargo.toml --all-targets -- -D warnings
cargo +1.95.0 fmt --manifest-path tools/ratchet/Cargo.toml -- --check
```

### When a dependency changes

The compiler counters build a scratch copy of the library with
`tools/ratchet/library.Cargo.lock` in place, so two runs resolve the same
crates. The lock pins the dependencies alone: the tool sets the root
package's `version` line in its scratch copy to the version that copy's
`Cargo.toml` declares, as cargo reads it (`cargo +1.95.0 metadata --no-deps
--offline` on the scratch copy, which resolves nothing and touches no network;
a version inherited from a workspace is cargo's to resolve and is read; the
manifest is never read by lines). The entry set is the one `[[package]]` of
that name with no `source` line; none or two, and the run stops naming what it
found (`tools/ratchet/src/tree.rs`, `package_of` and `lock_for_package`, called
by `materialize`). What cargo or rustup refuses stops as `cargo metadata
failed on the measured tree at <commit>: ` and their own words (the `error:`
line and every line after it up to the next blank line, then each `Caused by:`
block: a foreign workspace's stop names its `Cargo.toml`, an absent toolchain's
is rustup's and blames no manifest), and a missing `Cargo.toml` stops in its
own; the call's arguments are built in one place and pinned by a test, and a
workspace's package is the one whose `manifest_path` is the manifest; the
tool's unit tests read real minimal packages and materialize a Git repository
they build, then read the scratch lock it gets. So the committed lock's
own-version line is whatever it was at the last dependency refresh and is not
read, and a version commit (a release's `Cargo.toml` and `CHANGELOG.md`
alone) needs no lock edit. A PR that adds, removes or bumps a dependency in
the root `Cargo.toml` makes that lock stale, and `--check` stops with
`cargo clippy ... failed ...; the library lock is stale: refresh
tools/ratchet/library.Cargo.lock (docs/RATCHETS.md, "When a dependency
changes")` and records nothing. The refresh, tested on 2026-10-24 with a
planted `semver = "1"` (one entry gained, nothing else moved):

```sh
S="$(mktemp -d "${TMPDIR:-/tmp}/ratchet-lock-XXXX")"
git archive HEAD | tar -x -C "$S"
cp tools/ratchet/library.Cargo.lock "$S/Cargo.lock"
(cd "$S" && cargo +1.95.0 metadata --format-version 1 >/dev/null)   # updates the lock minimally
cp "$S/Cargo.lock" tools/ratchet/library.Cargo.lock
rm -rf "$S"
```

Commit the refreshed lock on its own, in the PR that moved the dependency;
then `tools/ratchet/run --check` again. A lock refresh moves no counter by
itself (the counters read the library's source, not its dependencies); if one
moves, the PR changed code too and the number stands on its own.

The stack's [gate-leg shape](https://github.com/Calhooon/bsv-stack-lean)
is a named job with its executable proof and recorded result. For these
measurement choices: T1 measures the source tree rather than chain history;
T2 is not exercised because no transaction verdict or chain proof changes;
T3 shares Cargo build output and interns duplicate tokens; T4 defines each
counter and comparison as executable arithmetic; T5 pins tools and input
provenance rather than trusting an issue's numbers; T6 supplies the command,
failure path, tests and CI job. The compiler, token and baseline choices all
have that same scope. Script/transaction conformance belongs to their code
lanes; this lane changes neither surface.

## The analyzers (#1333)

Every analyzer the workflows run, one row for each analyzer a step runs: the
command as the step runs it (where a step runs several, the one it runs
ahead of the others), the version the workflow pins, the event that runs it,
whether a failure gates anything, and what a pass does not prove. An analyzer
here reads the code, its manifests, its history or the workflows and reports
findings without running the crate's tests; compiling, testing, fuzzing,
mutation testing and benchmarks are not rows. The checks of a mutation run's
inputs (`mutants_entries.py`, `proof_mutant_listing.py`) are mutation
testing's and are not rows; the per-lint cell check (`proof_lint_cells.py`)
compares two of the ratchet's measurements, and its step is the ratchet's
row, with a Clippy row for the run of each tree it makes when a declared
lint is one the ratchet does not count. `stable` is the toolchain a hosted runner installs on the day of the run.

`cargo test --test arch_analyzer_table` holds the table to
`.github/workflows/`: every step that runs an analyzer it reads by its
command (the list is the test's `ANALYZERS`) is a row, and every row names a
step that exists (the workflow file, the job and the step's name), whose text
holds the row's command and whose workflow names each version in the row's
Version cell. A new analyzer step lands with its row; a new kind of analyzer
lands with its line in `ANALYZERS` too.

| Analyzer | Step | Command | Version | Event | Gates | Does not prove |
|---|---|---|---|---|---|---|
| rustfmt | `ci.yml` `lint` `Rustfmt` | `cargo fmt --all -- --check` | `stable` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`lint`) | anything about behaviour; the two fuzz manifests are checked by the same step, the ratchet's manifest by the `ratchet` step and the comparison tool's by `bench.yml` |
| ruff | `ci.yml` `lint` `ruff` | `"$RUNNER_TEMP/python-lint/bin/ruff" check --no-cache .github/scripts tools` | `0.17.6` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`lint`) | a finding outside the rule groups `ruff.toml` names (`E4`, `E7`, `E9`, `F`); anything about a script's behaviour, which its unit tests run |
| mypy | `ci.yml` `lint` `mypy` | `"$RUNNER_TEMP/python-lint/bin/mypy" --cache-dir "$RUNNER_TEMP/mypy-cache" .github/scripts tools` | `2.4.1` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`lint`) | a type error in a function without annotations, which mypy's defaults do not check; anything about a script's behaviour; the reading is under the runner's `python3` |
| Clippy | `ci.yml` `lint` `Clippy` | `cargo clippy --all-targets --all-features -- -D warnings` | `stable` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`lint`) | a lint that neither a group the crate turns on nor a lint the table of `Cargo.toml` denies by name holds (Clippy's nursery and cargo lints are taken by name, each declined one allowed there with its reason, #1334); a clean run on the next stable toolchain, whose lints differ; the targets are checked under every feature slice the step names and no other |
| indexing allowances | `ci.yml` `lint` `Clippy` | `python3 -B .github/scripts/indexing_allowed.py --check` | `stable` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`lint`) | that an entry's reason is true (a reviewer reads it); a site in code neither feature set compiles on the host (another target's `cfg`, a profile's, as `not(debug_assertions)`, a module feature turned off, an opt-in feature on while another is off, the unit tests, where the lint is not denied either); a site in the expansion of another crate's macro, which no lint reports, and an index whose base is an `ident` fragment of a macro of this crate (`$b[0]` under `$b:ident`), which Clippy reports at no level; the indexes of a repetition in a macro's body, which the compiler reports as one site for an expansion; a site that takes the place of another under the same item name of a file; code kept from a Clippy run by other means than a `cfg` that names `clippy` (such a `cfg` the check refuses, by a search of the text of the sources under `src/` and not by the compiler, which has no lint or flag for it); that a file denies the lint (the modules' own tests); only that the sites a Clippy run of the library with `clippy::indexing_slicing` forced names and a run with it at `warn` does not, under every feature and under `full`, each expansion of a macro of this crate a site of its own, are the sites the entries of `tests/indexing_allowed/` count, each entry with a reason (#1335). What it costs: four checks of the library, none shared with another command of the step; the two under every feature also check again the dependencies that the tests' dependencies widen (tokio, serde and what stands on them), which `--lib` builds with fewer features than the step's opening command, and the two under `full` make the dependencies' builds the step's `full` slice then finds made; on a development host with four build jobs and a new target folder, after the opening command's 61 seconds, the four took 15, 12, 11 and 9 seconds |
| cargo-deny | `ci.yml` `lint` `deny` | `cargo-deny --locked --all-features check bans licenses sources` | `0.20.2` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`lint`) | the RustSec advisories, read by `advisories.yml` and on a tag; a graph other than the three the step names |
| duplicate versions | `ci.yml` `lint` `deny` | `python3 -B .github/scripts/duplicate_versions.py` | `python3` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`lint`) | that a crate held in two versions is needed twice; only that it is a pair `docs/duplicate-versions.txt` holds |
| rustfmt | `ci.yml` `lint` `ratchet` | `cargo +1.95.0 fmt --manifest-path tools/ratchet/Cargo.toml -- --check` | `1.95.0` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`lint`) | the format of anything but the ratchet's own crate |
| Clippy | `ci.yml` `lint` `ratchet` | `cargo +1.95.0 clippy --locked --manifest-path tools/ratchet/Cargo.toml --all-targets -- -D warnings` | `1.95.0` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`lint`) | the lints of anything but the ratchet's own crate |
| ratchet | `ci.yml` `lint` `ratchet` | `tools/ratchet/run --check` | `1.95.0` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`lint`) | that a counter is low, only that no total rose against the base's own measurement and no floor of the base fell, and that the duplicate windows are within their ceiling (with no base, the hard limits, the ceiling and the floors' form alone); the counters are measured on the library at Rust 1.95.0 |
| public text | `ci.yml` `lint` `public text` | `python3 -B .github/scripts/public_text.py check --base "$base" --messages "$messages"`, with `--body` and the pull request's body when it has one, and `--bot` when the event says a bot account opened it | `python3` | every pull request, a docs-only one included, a push to a line that changes a file the caches are keyed on, the scheduled run on main (which reads nothing: no base), group of the merge queue, a dispatch (no base) and a tag | required (`lint`) | a word about people, roles or process, which no rule of it reads; a line already on the base; a dependent named by a name neither `docs/DEPENDENTS.md`'s tables of dependents nor `docs/dependents.lock` hold; a pull request's body edited after its last run, which no event of `ci.yml` reads again; a dash in a folder of recorded bytes (`RECORDED`) or in the tail a recorder writes in a test file (`RECORDED_TAIL`), or in the body or a message of a pull request a bot account opened; a commit message's last line, which the landing commit's check holds; it refuses a closing keyword inside a fenced code block, which GitHub does not read, and a dependent's name that is also an English word, as written |
| rustdoc | `ci.yml` `checks` `Documentation` | `cargo doc --no-deps --all-features`, under `RUSTDOCFLAGS: -Dwarnings`, then the same with `--document-private-items` under `-D rustdoc::all` (private doc tests allowed) | `stable` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`checks`) | that a doc's words describe its item; a doc test's result, which the Test Suite runs |
| gitleaks | `ci.yml` `checks` `Scan the commits the event brings` | `"$RUNNER_TEMP/bin/gitleaks" git --redact --no-banner --exit-code 1 -v --log-opts="${log_opts}" .` | `8.30.1` | every pull request, a push to a line that changes a file the caches are keyed on, the scheduled run on main, group of the merge queue, a dispatch and a tag | required (`checks`) | a secret its rules do not match; a secret in a commit outside the range the event brings |
| actionlint | `ci.yml` `checks` `workflows` | `"$RUNNER_TEMP/bin/actionlint" -no-color -shellcheck "$RUNNER_TEMP/bin/shellcheck"` | `1.7.12` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`checks`) | a workflow's meaning (what a job is allowed to do, what it runs) beyond its syntax, its expressions and the shell its steps run |
| shellcheck | `ci.yml` `checks` `workflows` | `"$RUNNER_TEMP/bin/shellcheck" .github/scripts/*.sh tools/ratchet/run`, and every `run:` block through actionlint (`-shellcheck "$RUNNER_TEMP/bin/shellcheck"`) | `0.11.0` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`checks`) | a finding under a check shellcheck leaves off by default; SC2312 (a command's exit status masked by a substitution or a pipe), an optional check off by default in the tool and not enabled here: read on 2026-12-11 with `-o check-extra-masked-returns` it names 33 sites, 3 in the shell files and 30 in `run:` blocks, 2 of those in the node oracle judge's workflows, each a command substitution inside a test, a message or an argument, and enabling it is a rewrite of each of them into a command of its own; a shell file the two paths do not name, which `tests/arch_ci_lines.rs` refuses among the tracked files |
| zizmor | `ci.yml` `checks` `workflows` | `"$RUNNER_TEMP/zizmor/bin/zizmor" --no-exit-codes --color never --no-progress --no-config --offline --persona pedantic --strict-collection --collect=all .github/workflows 2>&1 >/dev/null`, run for the list of what the tool read and judging no finding: the paths of the `completed <path>` lines of its log, sorted, are compared by `diff` with `git ls-files .github/workflows .github/actions`, sorted, and a file on one side alone fails the step | `1.33.1` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`checks`) | a finding, which this run does not judge (the `zizmor` step does); the tool documents no list of the inputs it read, so the list is its log's lines as version 1.33.1 words them, and a version that words them otherwise reads no file and fails the comparison |
| zizmor | `ci.yml` `checks` `zizmor` | `"$RUNNER_TEMP/zizmor/bin/zizmor" --no-config --offline --persona pedantic --strict-collection --collect=all .github/workflows`, the one command of a step of its own, so the tool's exit status is the step's: over every workflow, the node oracle judge's two among them, a finding of any audit failing the step, and so a workflow the tool cannot read (`--strict-collection`), a workflow a `.gitignore` names read with the others (`--collect=all`), each suppression a `# zizmor: ignore[<audit>]` comment with its reason and a row of `tests/arch_ci_lines.rs` naming its file, its audit and the lines that carry it, standing only on the line its reason describes; the step's whole text is held equal to a pinned text by `tests/arch_ci_zizmor_step_1340.rs` | `1.33.1` | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`checks`) | a finding of an audit that asks the network, which `--offline` does not run; a finding the tool keeps for its auditor persona (an explicit `persist-credentials: true` is one: exit 0 under pedantic, 13 under auditor; the checkout's own test of `tests/arch_ci_lines.rs` holds that case); a file outside `.github/workflows` (`.github/dependabot.yml`, which zizmor reads when handed `.github`); a step of the job before the scanner's two that changes the runner's environment or the installed tool, which is read in the diff; whether a suppression's reason still holds, which is read in the diff that moves its row |
| pin grep | `ci.yml` `checks` `workflows` | `grep -nE '^\s*-?\s*uses:' .github/workflows/*.yml` | none | every pull request that is not docs only, a push to a line that changes a file the caches are keyed on, the scheduled run on main, a group of the merge queue that is not docs only, a dispatch and a tag | required (`checks`) | that the pinned commit is the version its comment names |
| landing commit | `ci.yml` `checks` `The queued pull request is one commit carrying its landing message` | `python3 -B .github/scripts/landing_commit.py check` | `python3` | a group of the merge queue (on every other event that runs the step it judges nothing) | required (`checks`) | anything of the code; only that the queued pull request is one commit whose subject is its title and whose last line is the trailer |
| package size | `ci.yml` `checks` `package size` | `python3 -B .github/scripts/package_size.py check` | `python3` | every pull request, a docs-only one included, a push to a line that changes a file the caches are keyed on, the scheduled run on main, group of the merge queue, a dispatch and a tag | required (`checks`) | that the package holds what a user of the crate builds with; only that the `.crate` file `cargo package` writes from a clean copy of the commit (never the workspace) is at most the ceiling `package_size.py` holds below the registry's upload limit; a pull request of documents alone, whose Markdown under `src/`, `tests/rows/`, `changelog.d/` and `CHANGELOG.md` is packaged, is measured by its own run (the step runs on a docs-only change, as `secrets` does, with the runner's cargo; it compiles nothing) |
| public surface | `ci.yml` `checks` `Plan whether the change is docs only` | `python3 -B .github/scripts/public_surface.py --check` | `python3` | every pull request and every group of the merge queue | required (`checks`) | that a change of the surface is additive; only that `docs/public-surface.txt` is the sources' surface, written in the same change |
| test rows | `ci.yml` `checks` `Plan whether the change is docs only` | `python3 -B .github/scripts/rows_from_sources.py --check` | `python3` | every pull request and every group of the merge queue | required (`checks`) | that a row's words describe its binary; only that every test binary has its one row and its computed cells are its source's |
| changelog fragments | `ci.yml` `checks` `Plan whether the change is docs only` | `python3 -B .github/scripts/changelog_fragments.py --check` | `python3` | every pull request and every group of the merge queue | required (`checks`) | that an entry says truly what changed; only the fragments' form and `[Unreleased]` holding the generated block alone |
| guides | `ci.yml` `checks` `Plan whether the change is docs only` | `python3 -B .github/scripts/guides_check.py --check` | `python3` | every pull request and every group of the merge queue | required (`checks`) | that a guide's words describe the code; only that every file and item a guide names is in the tree and that no guide's table states a file's line count |
| links | `ci.yml` `checks` `Plan whether the change is docs only` | `python3 -B .github/scripts/links_check.py --check` | `python3` | every pull request and every group of the merge queue | required (`checks`) | that a link names the page its words mean, or that an anchor names a heading of its page; only that every relative link of `README.md` and the documents under `docs/` names a file or a folder of the repository |
| typos | `ci.yml` `checks` `Plan whether the change is docs only` | `"$RUNNER_TEMP/typos/bin/typos" --config _typos.toml` | `1.53.0` | every pull request and every group of the merge queue | required (`checks`) | that a word is the right word, only that it is no misspelling the tool's list holds; the released changelog, the BIP-39 word lists, the shared vectors, the fuzz corpus, the JSON files and the paths `_typos.toml` leaves out are not read, and the words and names it lists are taken as written |
| taplo | `ci.yml` `checks` `Plan whether the change is docs only` | `"$RUNNER_TEMP/taplo/bin/taplo" lint --no-schema "${toml[@]}"` (then `fmt --check` on the same files) | `0.9.3` | every pull request and every group of the merge queue | required (`checks`) | that a value is the right value or that a manifest is one cargo reads (no schema is read); only that every tracked TOML file parses with no key written twice and keeps the layout `taplo.toml` states, the fixtures under `.github/scripts/fixtures/` left as written |
| cargo-semver-checks | `ci.yml` `semver` `Check the public API against the base line's baseline` | `"$RUNNER_TEMP/tools/bin/cargo-semver-checks" check-release --baseline-rev "$baseline" --all-features` | `0.51.0`, Rust `1.95.0` | every pull request that is not docs only, and a group of the merge queue that is not docs only | required on `main` (`semver`) | a break the tool has no lint for (a retyped parameter, field or return: the public surface's row); a behaviour change |
| cargo-semver-checks | `release-checks.yml` `semver` `Check the public API against the previous published version` | `cargo semver-checks check-release --baseline-rev "$baseline" --all-features` | `0.51.0`, Rust `1.95.0` | a tag, and a dispatch of `docs.yml` or of this workflow | the tag's publish | the same as the row above, against the newest version crates.io serves |
| package size | `release-checks.yml` `package` `The package's size` | `python3 -B .github/scripts/package_size.py check --crate "$RUNNER_TEMP/release/bsv-rs-${TAG#v}.crate"` | `python3` | a tag, and a dispatch of `docs.yml` or of this workflow | the tag's publish | that the package holds what a user of the crate builds with; only that the package to publish is at most the ceiling below the registry's upload limit |
| cargo-deny | `release.yml` `advisories` `deny, all four checks` | `cargo-deny --locked --all-features check advisories bans licenses sources` | `0.20.2` | a tag | the tag's publish | an advisory published after the tag |
| cargo-deny | `advisories.yml` `advisories` `advisories` | `cargo-deny --color never --locked --all-features check advisories` | `0.20.2` | daily, and a dispatch | no: it opens, rewrites or closes the line's issue | anything but the RustSec database on the day of the run |
| actionlint | `docs.yml` `actionlint` `Lint the workflows` | `"$RUNNER_TEMP/bin/actionlint" -no-color` | `1.7.12` | a tag, the weekly run and a dispatch | the tag's publish | a workflow's meaning (what a job is allowed to do, what it runs) beyond its syntax, its expressions and the shell its steps run |
| pin grep | `docs.yml` `actionlint` `Every action pinned by a commit sha` | `grep -nE '^\s*-?\s*uses:' .github/workflows/*.yml` | none | a tag, the weekly run and a dispatch | the tag's publish | that the pinned commit is the version its comment names |
| cargo-machete | `machete.yml` `machete` `Run cargo-machete` | `"$RUNNER_TEMP/tools/bin/cargo-machete" --with-metadata` | `0.9.2` | a tag, the weekly run and a dispatch | the tag's publish | that a dependency it does not flag is used; it reads names, not the build |
| cargo-hack | `features.yml` `features` `Check every feature without dev dependencies` | `cargo hack check --each-feature --no-dev-deps --keep-going` | `0.6.45` | a tag, the weekly run and a dispatch | the tag's publish | a combination of two or more features |
| cargo-hack | `features.yml` `features` `Build every test, bench and example under each feature and each Clippy slice` | `cargo hack check --each-feature --clean-per-run --keep-going --tests --benches --examples` | `0.6.45` | a tag, the weekly run and a dispatch | the tag's publish | that a target runs; only that it builds |
| rustfmt | `features.yml` `wasm32-combined-sizes` `The probe's build test` | `cargo fmt --manifest-path tools/wasm-probe/Cargo.toml -- --check` | `stable` | a tag, the weekly run and a dispatch | the tag's publish | the format of anything but the wasm32 size probe's own crate |
| Clippy | `features.yml` `wasm32-combined-sizes` `The probe's build test` | `cargo clippy --manifest-path tools/wasm-probe/Cargo.toml --all-targets --features "block,transaction,wallet,auth,overlay,socketio" -- -D warnings` | `stable` | a tag, the weekly run and a dispatch | the tag's publish | the lints of anything but the probe's own crate, natively; its wasm32 build under each slice is the size step's, whose `-Dwarnings` holds its warnings |
| ratchet | `proof.yml` `proof` `P2, the per-lint cell check` | `tools/ratchet/run --revision "$BASE" --details "$RUNNER_TEMP/p2-base"` | `1.95.0` | a pull request labelled `lint` | no | a behaviour, and a site's line (the P2 header) |
| Clippy | `proof.yml` `proof` `P2, the per-lint cell check` | `cargo +1.95.0 clippy --lib --all-features --message-format=json -- --cap-lints warn "${warn[@]}"`, on the base's tree and then the head's, when a declared lint is one the ratchet does not count | `1.95.0` | a pull request labelled `lint` whose `Proof-lints:` line names a lint outside the pedantic group and the complexity bound | no | a site the source allows (the run honours `#[allow]`, as the Clippy step does); an undeclared lint of the run, which P2 does not read |
| rustfmt | `bench.yml` `benchmarks` `Test the comparison gate` | `cargo fmt --manifest-path tools/bench-compare/Cargo.toml -- --check` | `stable` | a dispatch that compares | no | the format of anything but the comparison tool |
| Clippy | `bench.yml` `benchmarks` `Test the comparison gate` | `cargo clippy --locked --all-targets --manifest-path tools/bench-compare/Cargo.toml -- -D warnings` | `stable` | a dispatch that compares | no | the lints of anything but the comparison tool |

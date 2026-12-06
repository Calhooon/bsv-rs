# Code-health ratchets

The ratchet step of the `lint` job in [.github/workflows/ci.yml](../.github/workflows/ci.yml)
measures the library and compares it with [ratchets.json](ratchets.json).
An increase fails with the counter, its limit and the excess. Each existing
oversized file also has its own line limit; a new oversized file is refused
even when another one disappears. Smaller results pass. This records debt
without permitting new debt to hide inside the same total.

## Run and record

The Rust binary is a separate crate at
[tools/ratchet/Cargo.toml](../tools/ratchet/Cargo.toml), outside the library's
workspace. Since `tools/ratchet` is a directory, its command entry point is
`tools/ratchet/run`. The root manifest and the library's public API are not
changed by this tool.

```sh
export CARGO_TARGET_DIR="$HOME/bsv/targets/oracle-ratchet"
mkdir -p "$CARGO_TARGET_DIR"
# Set TMPDIR to an existing external scratch directory if it is not set.
tools/ratchet/run             # one JSON object on stdout; progress on stderr
tools/ratchet/run --check     # exit 1 for increases, exit 2 for tool errors
tools/ratchet/run --check --against COMMIT # also protect the baseline itself
tools/ratchet/run --revision COMMIT  # measure the committed tree
tools/ratchet/run --details DIR      # also write the sites behind each counter
```

`--details DIR` (any mode) writes one JSON file per counter into `DIR`, which
must be outside the checkout: `pedantic_warnings.json`,
`cognitive_complexity_over_25.json` and `missing_docs.json` (each diagnostic's
lint, file, line, column and message), `functions_over_60.json` (path, name,
line, lines), `unwrap_expect.json` (path, line, call),
`duplicate_windows_40.json` (each excess window's path and line, and its
earliest occurrence's) and `files_over_800.json`. The lists are collected by
the walks that count, never feed a count, and each list's length is compared
with its counter before anything is written (a difference is exit 2); the
snapshot printed is byte for byte the one printed without the flag
(`the_details_list_every_counted_site_and_move_no_count`). A line number is
where the site stood in that tree; compare two trees by (lint, file) cells, as
P2 does, never by line.

The runner uses Rust **1.95.0**, including its Clippy and rustdoc, and the
tool's committed Cargo.lock. It builds the library from a temporary copy,
using [library.Cargo.lock](../tools/ratchet/library.Cargo.lock) for the library
dependencies. The library has no tracked Cargo.lock. Keeping this separate
measurement lock prevents changing dependency resolution from changing the
warning census. All Cargo calls that measure the library use `--locked`.
Dependency downloads are reads from the registry; no library code is run by
measurement. No wallet or network service is called.

Set `TMPDIR` (or `RUNNER_TEMP`) and `CARGO_TARGET_DIR` outside the checkout.
The runner refuses build output inside the checkout. The temporary copy is
removed at exit; library compiler output stays in `ratchet-library/` under
the external target directory, separate from the tool's own build.
Ordinary measurement reads current tracked and untracked, nonignored source
files, including uncommitted edits. `--revision` uses `git archive` instead.

To lower a bound, make the source improvement and commit it, then run:

```sh
tools/ratchet/run --record
tools/ratchet/run --check
git add docs/ratchets.json
git commit -m "ratchet: record the reduced code-health bounds"
```

Use `--record` only in a PR that explicitly says it records a new baseline.
Keep that baseline update in its own commit. `--record` requires committed
sources, unless `--revision COMMIT` explicitly selects a committed snapshot.
It replaces the whole baseline and records the measured commit, rather than
editing individual limits. CI compares the proposed baseline with the PR
base (or previous push; `ratchet` is a required context, so it stays on every
push when the measurements leave it, 2026-10-27) using `--against`, so raising a recorded limit cannot
hide an increase in code. An ancestor without a baseline is the bootstrap
case. Reviewers also compare the old and new JSON. A toolchain, method,
exemption or dependency-lock change
also needs an explicit review of the changed census; do not refresh a
baseline just to turn a red check green.

## The record and its census (#1187)

The record was lowered to the tree at `d2b38cc103dddafe6bc19ab3af45e093cf7568ac`
(`main` after the `v0.9.0` tag): 29 files over 800 lines (38 before), 39 counted `unwrap` and
`expect` calls (40), 84 functions over 60 lines (89), 7,561 duplicate windows
(8,257), 2,470 pedantic warnings (2,661), one function over the complexity
bound and no missing doc, both as before. Of the 29 per-file limits 22 fell and
7 stood; none was new. The record was written again from the tree at
`d08f6623723fe45dfb581c8eaff954e121f204a7` (#1316), after the splits of #1187
had taken 27 of those files under 800 lines: 2 files over 800 lines
(`src/auth/transports/http.rs`, `src/wallet/substrates/http_json.rs`, each at
its limit), the other six counters as before. Where each counter's weight sits
by module, the 56
pedantic lints by name with a proposed verdict for each, the duplicate runs
and a proposed target for them, and an open point about how
`pedantic_warnings` is measured (a forced warning ignores an `allow`, so the
counter cannot read 0 once a lint is declined) are in
[census/health-2026-12-05.md](census/health-2026-12-05.md).

## The proofs for a lint slice or a function cut (#1187)

P2 and P3 are scripts under `.github/scripts` with their tests
(`test_proof_*.py`: planted faults they must refuse, honest changes they must
pass), run on every pull request by the Test Suite's plan step; the extraction
check is the tool `tools/extract-check` (#1317), its own crate and lockfile,
whose format, lints and tests the lint job's ratchet step runs. The `proof` job
of [proof.yml](../.github/workflows/proof.yml) runs them on a pull request
whose labels ask (`lint`: P2 and P3; `cut`: P3, with the cut's two kinds
`moved-to-helper` and `new-function`, and the extraction check), reads the
body's `Proof-lints:` and `Proof-mutant-kinds:` lines, prints which ran and is
green when no label asks. No branch protection requires it, and the two labels
must exist on the repository before the job is used. By hand:

```sh
tools/ratchet/run --revision BASE --details "$D/base"; tools/ratchet/run --details "$D/head"
python3 -B .github/scripts/proof_lint_cells.py "$D/base" "$D/head" --declare LINT,LINT     # P2
(cd BASE_WORKTREE && cargo mutants --list) > "$D/m-base"; cargo mutants --list > "$D/m-head"
python3 -B .github/scripts/proof_mutant_listing.py "$D/m-base" "$D/m-head" --declare KIND --files $(git diff --name-only BASE)  # P3
cargo run --locked --manifest-path tools/extract-check/Cargo.toml -- --base BASE --head HEAD   # the extraction check
```

What each does not prove is in its header: P2 no behaviour and no site's
line; P3 no expression's meaning (two rewrites with one listing) and no kill,
and it has no kind for a function moved to another file.

The extraction check, by hand (ten lines):

1. `--base` and `--head` are commits; `--file PATH` judges one file; `--guard NAME` adds a guard type or method.
2. For every function whose body differs, it puts each function the head adds back at its call and compares the result with the base's body as token trees (comments and layout aside).
3. It puts a call back only in a shape that is the same program by construction (its header, `tools/extract-check/src/lib.rs`, lists them): plain arguments bound to parameters of their own names, a whole statement, one `let` or the tail, `?` only through the caller's own `Result` type.
4. Each function prints `PASS (locals whose drop moved: ...)` or `REFUSED (<place>: <reason>)`; any refusal, or nothing judged, exits 1. A refused cut is read by a person.
5. A PASS says the cut function evaluates the old statements in the old order, so the order of its refusals is the old order.
6. It does not say when a local that now lives in an added function is dropped: each PASS lists those locals, and a reader checks any that holds a guard, a lock or a file the guard list does not name.
7. It does not compare a parameter's type with its argument's: a value passed by reference where the base used it in place is listed with the PASS.
8. Macros are compared as written, not as expanded; a generic or `impl Trait` added function is refused.
9. It reads one file at a time: an added name that a glob import in another file now resolves to is not searched.
10. Its tests are the red corpus (`tests/corpus.rs`) and a property test against a plain expansion of generated cuts (`tests/property.rs`).

## Mutation floors (#602)

The record's `mutation_floors` member holds the nightly mutation gate's floors
outside the gate paths (`docs/NIGHTLY.md`): a map from a file under `src/` to
`{"percent": N, "issue": URL}`, N the file's complete measured score rounded
down. It is never measured here: `--record` carries the recorded member over
unchanged, and `--check --against COMMIT` refuses a floor lowered or removed
from the base's record (`mutation floor lowered: PATH: N% < M% (-K; a floor is
never lowered)`, `mutation floor removed: PATH was M% ...`); a raised floor or
a new entry passes (`a_lowered_or_removed_mutation_floor_is_refused_602`).
The entries are written by `.github/scripts/mutants_record.py floors --write`
from a complete run's artifacts, which only raises.

The bootstrap baseline is measured from `origin/beta` at
`4e4b40c6ad3c71359384580347be888a699f6f8b` (the tip at landing: v0.8.2 plus
#116's `script` gate in `sighash.rs` and the k256 0.14 move of #125, which
between them add two lines to `sighash.rs`, nine to `p256.rs`, five duplicate
windows and two pedantic warnings against the v0.8.2 tree, and remove one
function over 60 lines), not inferred from the issue's earlier summary. In that tree five wordlist files had 2,061
lines and the other four data files were shorter; the bootstrap exempted all
nine by name, and #89 replaced them with text files the census does not read. The source commit is provenance, not a number to minimize.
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
| `files_over_800` | Number of files with more than 800 physical lines, with a sorted `{path, lines}` inventory. A final line without a newline counts. No path is exempt: the BIP-39 wordlists are `.txt` data since #89 and outside the census. | Large files obscure ownership and review. [#85](https://github.com/Calhooon/bsv-rs/issues/85) and [#86](https://github.com/Calhooon/bsv-rs/issues/86) split the interpreter and BEEF/transaction surfaces. The other entries remain visible for follow-up lanes. |
| `unwrap_expect` | Spelled `.unwrap(...)`, `.expect(...)`, `Type::unwrap(...)` and `Type::expect(...)` calls, including turbofish calls and calls inside macro token bodies. Rust tokens distinguish calls from comments, strings, fields and `unwrap_or`. | A panic cannot be recovered on the wasm host. [#80](https://github.com/Calhooon/bsv-rs/issues/80)'s allowlist classifies the surviving sites; an allow in source never discounts this lexical count. |
| `functions_over_60` | Parsed free functions, impl methods and trait default methods whose body spans more than 60 physical lines, including its braces. Signatures and attributes are excluded. Closures and macro-generated functions are not counted as function declarations. | Shorter functions expose control flow and make tests more focused. The extraction lanes #85 and #86 reduce these alongside their file inventories. |
| `cognitive_complexity_over_25` | Distinct root-library Clippy `cognitive_complexity` warnings, with `cognitive-complexity-threshold = 25`. | Excess branching makes the rules harder to review. Control-flow extractions should reduce this without changing evaluator behavior; #85 and #86 carry the relevant witnesses. |
| `missing_docs` | Distinct root-library `missing_docs` warnings from `cargo doc --no-deps --lib --all-features`, with `RUSTDOCFLAGS='--cap-lints allow --force-warn missing_docs'`. | A new public item needs a stated contract. This should stay empty; a public-surface change must supply its docs. |
| `duplicate_windows_40` | Excess occurrences of identical sliding windows of 40 production Rust tokens, summed across files. For a window seen N times, count N minus 1; overlapping windows count and no window crosses a file boundary. FNV-1a hashes length-delimited UTF-8 token spellings into 64 bits; exact interned-token comparisons settle hash collisions. Identifiers and literal values are retained; whitespace, comments and doc attributes are omitted. | Repeated implementation drifts when a rule changes. Extract shared logic in a behavior-preserving lane with witnesses; #85 and #86 can reduce their repeated blocks. This is a duplication signal, not a count of independent refactor opportunities. |
| `pedantic_warnings` | Distinct root-library Clippy warnings emitted with `--cap-lints allow --force-warn clippy::pedantic --force-warn clippy::cognitive_complexity`, excluding the separately counted cognitive lint. | New code should not expand the review backlog. Reduce warnings in focused lanes; no blanket allow is a substitute for review. |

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

The [independent tool tests](../tools/ratchet/src/) check exclusions,
threshold boundaries, duplicate-window accounting, diagnostic scoping,
baseline validation and each independent counter's rejection. Run them with:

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

# Build, gate and records

How the crate is built and checked, for whoever changes it. The
[README](../README.md) links here; the rules are the root
[CLAUDE.md](../CLAUDE.md).

```sh
cargo build --examples --all-features
cargo test --test readme_examples --test merkle_path_lone_leaf --test script_work_budget --all-features
cargo fmt --all -- --check
```

`tools/gates/run` runs on a contributor's machine the gates of `ci.yml`'s
`test`, `lint`, `checks`, `scripts-tests` and `semver` jobs, each by its step's own command
(`--fast` for the gates that build nothing, rustfmt among them, which every
run takes before the gates that build; `CLAUDE.md`, "Checking a
change"); the required checks it cannot run, `dependents`,
`tests (32-bit, affected)`, `fuzz corpus replay`, `tests (feature sets)`,
`tests (windows, affected)` and `sibling-judge`, it names with `--list`.

[.github/workflows/ci.yml](../.github/workflows/ci.yml) is the required set and
the only workflow a push or a pull request starts: the tests, `lint`
(formatting, clippy, deny, the ratchet and the Python scripts' ruff and
mypy as steps), `checks` (vectors, the
fixtures, the front page, the Release page script's tests, the secrets scan, Documentation, the combined wasm32 slice and the library on the
minimum compiler, the number `Cargo.toml`'s `rust-version`, as steps) and the line checks, exactly the contexts the line's protection
requires, four of them judging what a change reaches on a pull request and a group of the merge queue:
`tests (32-bit, affected)` (the tests the change reaches, on a 32-bit target, in three
shards it is green only when each is) and `fuzz corpus replay` (the checked-in corpus of each fuzz
target the change reaches, run once, in three shards each holding whole sanitizer and feature sets), each run whole on `main` where it saves the caches it restores; `checks` is the one context of its gates' job and of the scripts' own tests' job beside it (#1773); `tests (feature sets)` (every target built under each Clippy slice, #1772, for a change that moves a compilation: the plan's `compiles`, a document's or a script's change alone building nothing) and `tests (windows, affected)` (the tests the change reaches, on Windows, in three shards it is green only when each is), each required since both were green on the group whose head was `main`'s tip;
each gate step prints its own `PASS` or `FAIL` line and the job's
last step names every gate that failed. The checks that judge something other than the commit
run on dispatch and before every tag, each in its own workflow: [bench.yml](../.github/workflows/bench.yml) (the benchmark
build and the scoreboard on tags; regression comparisons on branch dispatches),
[msrv.yml](../.github/workflows/msrv.yml),
[features.yml](../.github/workflows/features.yml) (each feature alone, the
other wasm32 slices, the tests on a 32-bit target and the tests with each of the
unstable `a8-read-in-place` on; a dispatch's `jobs` input,
`-f jobs=tests-32-bit,tests-a8-read-in-place`, runs the jobs it names alone), [machete.yml](../.github/workflows/machete.yml) (unused
dependencies) and [docs.yml](../.github/workflows/docs.yml) (workflow lint).
The `checks` job's Documentation step runs `cargo doc --no-deps --all-features`
with warnings denied (#515), then every item, private ones too, under
rustdoc's own lint group (#1337).
The CI badge reads `ci.yml` on `main`; a run cancelled because
a newer push superseded it is never a red.
`ci.yml` checks out the pinned external conformance corpus for the `checks` job's vectors step;
a local run without that corpus can skip those tests and is not conformance
evidence.
[RELEASING.md](../RELEASING.md) defines the machine gate and trusted publication
from tags. [CHANGELOG.md](../CHANGELOG.md) holds release and API migration notes.

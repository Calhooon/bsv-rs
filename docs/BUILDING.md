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
`test`, `lint`, `checks` and `semver` jobs, each by its step's own command
(`--fast` for the gates that build nothing, rustfmt among them, which every
run takes before the gates that build; `CLAUDE.md`, "Checking a
change"); the required checks it cannot run, `dependents`,
`tests (32-bit, affected)` and `sibling-judge`, it names with `--list`.

[.github/workflows/ci.yml](../.github/workflows/ci.yml) runs the checks a change waits for.
A pull request is judged by the Test Suite on Linux, `lint` (formatting, Clippy, cargo-deny),
`checks` (two jobs: the vectors and the fixtures; the secrets scan, the combined wasm32 slice and
the library on the minimum compiler, the number `Cargo.toml`'s `rust-version`), `semver` and
`sibling-judge`; the merge queue adds the pinned dependents and the 32-bit tests. Each gate step
prints its own `PASS` or `FAIL` line and the job's last step names every gate that failed. The
same file, dispatched each week and called by every tag, runs the other platforms, the feature
sets, the scripts' tests, the workflows' lint, the documentation's build with warnings denied and
the package's size. Each other workflow runs on dispatch and before every tag:
[bench.yml](../.github/workflows/bench.yml) (the benchmark
build, the scoreboard and, on a branch, the regression comparisons),
[msrv.yml](../.github/workflows/msrv.yml),
[features.yml](../.github/workflows/features.yml) (each feature alone, the
other wasm32 slices, the tests on a 32-bit target; a dispatch's `jobs` input,
`-f jobs=tests-32-bit,wasm32-slices`, runs the jobs it names alone), [machete.yml](../.github/workflows/machete.yml) (unused
dependencies) and [docs.yml](../.github/workflows/docs.yml) (workflow lint).
The CI badge reads `ci.yml` on `main`; a run cancelled because
a newer push superseded it is never a red.
`ci.yml` checks out the pinned external conformance corpus for the `checks` job's vectors step;
a local run without that corpus can skip those tests and is not conformance
evidence. The same step reads three corpus families of the specification: set `BSV_SPEC_DIR` to
a checkout of `Calhooon/bsv-script-lean` at the commit in `tests/sibling/PIN` to run them.
[RELEASING.md](../RELEASING.md) defines the machine gate and trusted publication
from tags. [CHANGELOG.md](../CHANGELOG.md) holds release and API migration notes.

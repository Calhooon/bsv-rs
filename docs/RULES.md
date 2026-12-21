# The rules of a change

The rules a change to this crate keeps beside the numbered rules of the root guide
(`CLAUDE.md`), each in plain words with its reason. A rule the root guide or another
document already states is linked here, not repeated. Read this page and the root guide
before you change the crate.

## Before you say a change is done

1. **Run the local gates on the final commit.** Run `tools/gates/run` (the root guide,
   "Checking a change") on the commit you hand over, with a target dir of your own
   (`CARGO_TARGET_DIR`), and give its last summary line and every gate it reports red or
   not run, with the reason. It runs the steps of the required checks as `ci.yml` writes
   them, so a gate not run here is judged only after the push. A gate your task names
   that the tool does not hold is run as the task says. The tool's `rustfmt` gate runs
   every `cargo fmt` line of the `lint` job's Rustfmt step (the crate's manifest and the
   fuzz manifests), and its `documentation` gate the `cargo doc` of the `checks` job: a
   change that adds a public item or a doc link is judged by both, never by the crate's
   own `cargo fmt --check` alone.
2. **The rows gate is two commands.** `python3 -B .github/scripts/rows_from_sources.py --check`
   and `python3 -B -m unittest discover -s .github/scripts -p 'test_rows_from_sources.py'`,
   the check in `checks`' plan step and the tests in `checks (scripts' tests)`, both under
   the required `checks`; the check alone has passed where its tests then
   failed. If the second fails on "the writer rewrote", run the script with no flag (the
   writer), read the row it rewrote and commit it. The rows themselves are one file each
   under `tests/rows/` (`tests/CLAUDE.md`, "Files").
3. **The spelling check reads names as well as text.** `checks`' plan step runs
   `typos --config _typos.toml` at the version `.github/typos-requirements.txt` pins, over
   file names and contents outside the paths `_typos.toml` leaves out; run that version on
   your final tree (in a virtual environment of your own), and the TOML check's two
   commands the same way (rule 18). A slug, a test's name or a file's name is
   made of dictionary words, and a possessive is never written as a plural without its
   apostrophe: reword it. A name is the hardest text to change once
   it has landed.
4. **Main's classic protection and its merge queue ruleset each require the same ten
   checks**: `Test Suite (ubuntu-latest, stable)`, `lint`, `checks`, `dependents`, `semver`,
   `tests (32-bit, affected)`, `fuzz corpus replay`, `tests (feature sets)`,
   `tests (windows, affected)` and `sibling-judge`; a change of a
   required check changes both (`RELEASING.md` step 2).
   Every landing goes through main's merge queue, which runs them again on the group's
   head, the very tree that merges (`RELEASING.md` step 25; the judge's sweep verifies the
   queue's ruleset).
   `sibling-judge` judges a pull request's head that is behind `main` on its own change over
   its one merge base with `main`'s tip, its `sibling-run.yml` held to the tip's, says so in
   its title, and refuses it as behind `main` with no single merge base or when its own read
   of main's rules fails or finds no merge queue rule (rebase, all-green) in a ruleset that
   requires `sibling-judge`; a group of the queue is judged on `main`'s tip, and one whose
   base lacks the tip is refused. It is a required check,
   never an optional one. What each event runs is rule 18; the six
   checks a machine cannot run here are named by `tools/gates/run --list`.

## Tests

5. **An answer two code paths must agree on is built with a property test from its
   opening commit.** Two readers of one format, a streaming and a whole-buffer door, a
   synchronous and an asynchronous form: the test generates its inputs with this crate's
   own writers over a small alphabet of shapes (every order of a few entries, repeats,
   each kind of entry) and compares every path's answer with the others and with an
   oracle written in the test in the plainest form, sharing no code with the paths.
   Reading such a change finds few of its wrong answers; a generated test finds them in
   one run. A change that adds such an answer without this test is not finished.
6. **Figures that differ by target are chosen at compile time.** A test that pins sizes,
   layouts or figures that differ by target picks its target's figures by `cfg` arms
   ending in a `compile_error!` arm, and states what it can as `const` assertions, so
   `cargo check --tests --target <t>` proves them on a machine that cannot run that
   target. Such a test must then run on a 32-bit target before the change lands, and the
   change says so: a table that was only type-checked for a target can still be wrong
   there. `ci.yml`'s `tests (32-bit, affected)` runs it on every pull request and every
   group of the merge queue, and `fuzz corpus replay` replays the corpus of each fuzz
   target the change reaches; each is a required context of `main` (rule 4), so a red run
   of either holds the merge (rule 18).
7. **A test's wall-clock deadline is at least 30 seconds.** A test that does not test a
   deadline gives its client, its server and its waits no deadline under 30 seconds,
   whatever a shared harness defaults to; a test that does test a deadline says so in its
   name and sends nothing large. A change that adds or changes a test doing network,
   async or timed work runs it 50 times, three instances at once, and states the count and
   the slowest run. A slow hosted runner (three cores, a debug build) takes several
   seconds for what a fast machine does in half a second.
8. **A flake under load is shown with the test's own load.** A witness adds at most two
   more instances of the same test binary, never a machine-wide load generator such as
   `yes` or `stress`, and stops them before the tally is read; a flake at a minute's
   boundary is reached by the clock alone. A load generator starves every other job on the
   machine.
9. **A test that can allocate without bound on a planted fault runs under a time limit of
   a minute** and is never left running: such a fault can take the machine's memory in
   seconds. A change that needs a mutation pass names its files and the count
   `cargo mutants --list` gives; the pass runs on the hosted runners.
10. **The conformance corpus is read at the commit its test pins.** Point
    `BSV_CONFORMANCE_DIR` (root guide, rule 3) at the corpus of the `ts-stack` commit the
    `checks` job of `ci.yml` checks out (the `ref` of its step "Check out the ts-stack
    conformance corpus", the commit `tests/conformance_scripts.rs` names in a comment):
    `git -C <ts-stack> archive <pin> conformance | tar -x -C <folder>`,
    never at whatever a checkout holds; a conformance failure is then a finding, never the
    environment's.

## Public text

11. **Text about a wide mechanical change names the lint and the module group.** The
    commit message, the pull request's body, the changelog fragment and the guides of a
    lint slice or a rewrite over many files say what is adopted and what the code does
    now. They give no count of sites in a file or a module, no place (a file with a line,
    a function) where a lint fired or a rewrite was made, and nothing that was not covered
    or not checked before. A figure another landing can move lives in its record file
    alone, and a sentence that needs it says "the record". Such figures and places go
    stale with the next landing.
12. **Public text carries no word of how the work was organized.** No name of a review or
    of a round of work, no numbered point of a review, and no name of a branch's tip for a
    commit under test (say "the code before this change"), in comments and test names as
    in prose; no em dash, no ordinal formed from the word for one (write "opening" or "earliest"), and no claim that the crate conforms
    without a run that shows it. Such words describe the process, not the code.
13. **A tool's configuration is public text.** An allow list, an ignore list, a baseline or
    a suppression never quotes prose from a record, a message or a person, and never names
    a dependent (the list of dependents is `docs/DEPENDENTS.md`). An entry is an
    identifier, a pattern, a reference's own text (saying where the reference writes it)
    or a test's name; a file whose words must stand as written is left out by its path,
    with a neutral reason. The allowlists of `.gitleaks.toml` let through recorded test
    material that looks like a key, each with its reason, and none is for a real secret;
    an ordinary change adds no entry, and an entry a change must add is one anchored
    literal, never a path. A configuration is read by everyone, as widely as the code it
    configures.
14. **A difference from another implementation is stated**, and a defect of the other
    side that a peer's input can reach is reported to its maintainers privately before
    any public text names it: the root guide's rule 1. A defect of this crate reachable
    from outside input is worked as the root guide's rule 12 and `SECURITY.md` say.

## What a change may carry

15. **The changelog is fragments.** A change adds one file under `changelog.d/` and never
    edits `CHANGELOG.md` (the root guide's rule 10); a break still states its
    `Migration:`, which `checks`' plan step judges. A branch older than the fragments that
    carries an entry under `## [Unreleased]` moves it into a fragment when it is rebased.
16. **The node oracle judge's own files go alone.** The required check `sibling-judge`
    refuses a pull request that changes more than one of three classes: the judge (its two
    workflows `.github/workflows/sibling-run.yml` and `sibling-judge.yml`,
    `tests/arch_ci_sibling_judge_97.rs`, every script under `.github/scripts/` with
    `sibling_` in its name, and everything under `tests/sibling/` but the pin and the
    column), the pin, and the crate (everything else). Documents (every file under
    `docs/`, each `CLAUDE.md`, `CHANGELOG.md`), changelog fragments and test rows ride with
    any of them; `README.md`, `RELEASING.md`, `SECURITY.md` and every other file are the
    crate's. The column (`tests/sibling/column.json`) rides with the crate, with the pin or
    alone, never with the judge. A change that needs two classes is two pull requests. The authority is `class_of` in
    `.github/scripts/sibling_judge.py`, run here as the gate `judge-class`; a tool that
    sweeps a whole folder (a formatter, a linter's fix) leaves the judge's files as they
    are. A mixed pull request stalls every landing behind it.
17. **A patch changes no default of a wire, an auth or a payment path.** On a stable line
    the behaviour a published client or door shows by default stays the default: what it
    sends, in which order, what it signs, what it accepts. A newer behaviour of the
    reference arrives as one opt-in a caller turns on, its documentation saying what the
    other side must honour for it to work. A task that would move such a default stops
    before it is built and says which default. Deployed wallets and doors honour the old
    default, and a payment that fails against them is lost to the user.

## What CI runs

The gates and the workflows, as the root guide's rule 7 held them until the root guide was cut to
what every task needs (#1330).

18. **Clippy is `-D warnings`, rustfmt is law, doc tests compile.** `cargo clippy --all-targets --all-features -- -D warnings`, `cargo fmt --check`, `cargo test --doc --all-features`, `RUSTDOCFLAGS="-D warnings -D rustdoc::all -A rustdoc::private_doc_tests" cargo doc --no-deps --all-features --document-private-items` (every item's doc, private ones too, under rustdoc's own lint group, a step of `checks` since #1337), `cargo build --examples --all-features`, `cargo test --test readme_examples`, `python3 -B .github/scripts/public_surface.py --check`, `python3 -B .github/scripts/changelog_fragments.py --check`, `python3 -B .github/scripts/guides_check.py --check` (every file and item a guide names is in the tree, and no guide's table states a file's line count), `python3 -B .github/scripts/links_check.py --check` (every relative link of `README.md` and `docs/` resolves), `python3 -B .github/scripts/package_size.py check` (the package `cargo package` writes is at most a ceiling below the registry's upload limit; `docs/` is not packaged, #1458), `typos --config _typos.toml` at the version `.github/typos-requirements.txt` pins (the spelling of every file, the crate's sources under `src/` among them, but the paths `_typos.toml` leaves out, each with its reason; #1341), `taplo lint --no-schema` and `taplo fmt --check` on the tracked TOML files at the version `.github/taplo-requirements.txt` pins (every file parses with no key written twice and keeps the layout `taplo.toml` states, with the reason of each choice: no key, item or comment moved, the fixtures left as written; #1341) and `python3 -B -m unittest discover -s .github/scripts -p 'test_public_surface.py'`, `ruff check --no-cache .github/scripts tools` and `mypy .github/scripts tools` (at the versions `.github/lint-requirements.txt` pins: the `lint` job's `ruff` and `mypy` steps, #1339) and `actionlint -no-color -shellcheck <shellcheck>` (actionlint 1.7.12 with shellcheck 0.11.0, and that shellcheck over `.github/scripts/*.sh` and `tools/ratchet/run`, the `workflows` step of `checks`, #1340), and in the step after it, `zizmor`, whose `run:` is this one command, `zizmor --no-config --offline --persona pedantic --strict-collection --collect=all .github/workflows`, at the version `.github/zizmor-requirements.txt` pins, over every workflow, a finding of any audit or a workflow the tool cannot read failing it, the files it read held equal to the files git tracks under `.github/workflows`, the text of both steps held equal to a pinned text (`tests/arch_ci_zizmor_step_1340.rs`) and each suppression a `# zizmor: ignore[<audit>]` comment with its reason and a row of `tests/arch_ci_lines.rs` (#1340) all green before a push. Clippy's pedantic group is denied whole in `Cargo.toml`'s `[lints.clippy]`, in every target (#1369; the lints #1359, #1360, #1361, #1362, #1363, #1364 and #1368 took to no site one by one): each lint of it declined allowed there once with its reason on the line above, the four cast lints and `too_many_lines` (at `clippy.toml`'s 60 lines) denied for the library outside the unit tests by `src/lib.rs`, and every allowance of a lint of the group the table does not decline, and under `src/` of the four `src/lib.rs` denies, a site of `ALLOWED` with its reason, held by `tests/arch_pedantic_style_denied_1359.rs`, which reads the group as the gates' stable lists it; since `missing_errors_doc` does not read a method of an `#[async_trait]` trait or one returning `impl Future`, the same test holds every method of a public trait that returns a `Result`, an alias of one or a future of one, read from `docs/public-surface.txt`, to its `# Errors` section. Clippy's nursery and cargo lints are taken by name in `Cargo.toml`'s `[lints.clippy]`, never as a group: each declined one allowed there with its reason on the line above, the cargo lints and every adopted nursery lint denied, the Clippy toolchain they were read on named and held to the gates' stable (#1334), held by `tests/arch_nursery_cargo_lints_1334.rs`, whose `ALLOWED` names each allowance of a lint the table denies that a source keeps; the lints rustc leaves off are taken by name in `[lints.rust]` the same way (#1336): `let_underscore_drop`, `redundant_imports`, `trivial_casts`, `unused_qualifications` and `elided_lifetimes_in_paths` denied there, held by the same test with the groups `let_underscore` and `rust_2018_idioms` never named and the two `expect(unused_qualifications)` of `src/util/non_exhaustive.rs` (the item of each macro that resolves a pin's public path) its only allowances of them, and `unreachable_pub`, `missing_docs` and `missing_debug_implementations` denied there too and `unsafe_code` forbidden (#135), `unreachable_pub` and `missing_debug_implementations` held by `tests/arch_public_surface_budget_1331.rs`. A pull request into `main` and a push to `main` run exactly the required set of its protection (`ci.yml`'s triggers name `main` alone, no condition of it reading `beta`'s ref, `tests/arch_ci_lines.rs`, #1357) (the Linux stable cell, whose context `Test Suite (ubuntu-latest, stable)` is reported by `test-verdict` for the suite's two parts run side by side, `test` (the unit tests under both feature sets, the memory profiling, tracing sink and doc tests) and `test-integration` (every integration test, or the ones the change reaches), red unless both pass and carrying their matrix so each cell of a dispatch keeps its name, `test` alone saving the dependencies' cache, `lint` and `checks` with the small gates as steps (the combined wasm32 slice among them, and beside it `full,wasm` on the same target since #96, then the slice's probe built under the compiler the job pins by number and held to its ceiling in `docs/wasm-budgets.json` since #1354, and the `msrv` step, the library checked with every feature, native and on wasm32, on the compiler `Cargo.toml`'s `rust-version` names, the number read when the step runs; `docs/lanes/ci-speed-2.md`), `dependents` on `main` alone; a push less `semver`, which reads a pull request, plus `semver tool cache`, the seed of `semver`'s tool cache, which judges nothing, #696; a push runs `ci.yml` only when it changes a file the caches are keyed on (the manifest, a lockfile, a toolchain file, a cargo configuration file, the node oracle's pin, `ci.yml` itself: the `push` trigger's `paths`, derived from the cache steps), every other change having run the required set on the tree that merges as a pull request, and a scheduled run twice a day on `main` runs a push to `main`'s set less `dependents`, saving the caches main's pull requests restore (`tests/arch_ci_pr_runs_the_required_set.rs`); a group of `main`'s merge queue, `merge_group`, every context `ci.yml` reports for `main` (`REQUIRED_ON_MAIN`) with `semver`, its base the group's base commit, and `checks`' `landing commit` step holding the queued pull request to one commit, its title as its subject and the trailer as its last line; `sibling-judge`, also required, posted on a group by the judge); four of the set's contexts judge what the change reaches, on a pull request into `main` and a group of its merge queue: `tests (32-bit, affected)`, green only when each of its three shards is (the shards, `BESIDE_THE_SET`, report no required context themselves), the shards running under nextest the unit and integration targets the Test Suite's plan reaches on `i686-unknown-linux-gnu` under `full`, a third of their tests each by the hash of each test's name, less the tests the one table `.github/tests-32-bit-excluded.txt` names (the whole `--lib --tests` when the plan says everything, nothing built when it reaches no target), and `fuzz corpus replay`, the checked-in corpus of each fuzz target `speed_guards.py reach` finds by path run once (`-runs=0`) as the nightly builds the target (nothing built when it reaches none), green only when each of its three shards is (each shard replays the reached targets of the sanitizer and feature sets `speed_guards.py reach --shard` deals it, a set whole to one shard; the shards, `BESIDE_THE_SET`, report no required context); `tests (feature sets)`, every test, bench and example built under each slice of `lint`'s Clippy step as the step lists them (#1772), and `tests (windows, affected)`, the targets the plan reaches run on Windows, green only when each of its three shards is (the plan, made on Linux, and the shards, `BESIDE_THE_SET` and `PUSH_SEEDS`, report no required context), each required since both were green on the group whose head was `main`'s tip, a push to `main` and the scheduled run running both whole and saving the caches their pull requests restore; `checks` is the one context of the job `checks` (`checks (gates)`) and of `scripts-tests` (`checks (scripts' tests)`, every scripts' test run beside it, off its path), red unless both pass (#1773); a push to `main` and the scheduled run on `main` run both whole and save the caches they restore (the 32-bit build; cargo-fuzz and each fuzz shard's build, keyed by `nightly.yml` and the shard), so `nightly.yml` and the fuzz crate's manifest are among the push trigger's `paths`; and a pull request into `main` runs two jobs outside `ci.yml`, each reporting no required context: stage R of the node oracle's judge (`sibling-run.yml`'s `raw`, #97, `RELEASING.md` step 25), running the judge's line's harness (`main`'s, #1357), and `proof.yml`'s `proof`, which runs the proofs a pull request's label `lint` or `cut` asks for and nothing without one (#1187, `docs/RATCHETS.md`), and the trampoline `sibling-judge.yml` on `main` posts the App's check `sibling-judge`, a context nothing requires until `main`'s protection requires it at the minor's merge, and `main`'s merge queue ruleset since it was made (never `beta`'s; `RELEASING.md` step 25)); a dispatch of `ci.yml` (the nightly's, one by hand) and a tag's call run the whole test matrix (Linux, macOS, Windows × stable, beta) and `dependents`, and the `sibling` job, the node oracle's harness, runs on those two events alone; separate workflows run on dispatch and before every tag (`bench.yml`, `msrv.yml`, `features.yml` with the other seven wasm32 slices and, since #96, the unit and integration tests run on a 32-bit target, `i686-unknown-linux-gnu` under `full`, its exclusions by name with a reason each in the one table both 32-bit jobs read (`tests/arch_ci_32_bit_96.rs`), and, since #601's build step 5, the whole unit and integration suite and the two wasm32 slices of a pull request with the unstable `a8-read-in-place` on (`tests-a8-read-in-place`, no test excluded; a pull request's own guard two commands, Clippy on `full,a8-read-in-place` and the combined wasm32 slice with the feature; `tests/arch_ci_a8_read_in_place_601.rs`) (the 32-bit job also runs the number type's unit tests and long rows, the engine every build runs since #514's switch), `machete.yml`, `docs.yml` for actionlint and, by its dispatch alone, `release-checks.yml` (#99); `tests/arch_ci_pr_runs_the_required_set.rs`; decided on 2026-10-27). After #515's protection update, `Documentation` is required on `main` in `ci.yml` (a step of `checks` since the bundling); benchmark comparisons skip tag refs while builds and the scoreboard still run (decided on 2026-10-30). Every analyzer the workflows run, with its command, version, event and gate, is a row of `docs/RATCHETS.md`, "The analyzers", held to the workflows by `tests/arch_analyzer_table.rs` (#1333).

    Once `.github/workflows/weekly.yml` is on `main`, where it arrives with the release, it dispatches `ci.yml` with the whole test matrix and the five separate workflows on `main`, the only line (#1357), once a week, one after another (#1025, `tests/arch_ci_weekly_1025.rs`), and with `docs.yml`'s dispatch `release-checks.yml`, the seventh workflow a tag's run calls (#99), which the week reaches inside that run and does not dispatch; `bench.yml` it dispatches as a tag's run calls it (`-f bench_build_only=true`: the benches built and the scoreboard run, no benchmark measured and no speed compared, the run's summary saying so; a comparison is a plain dispatch of `bench.yml`, before a tag by `RELEASING.md` step 4, or the speed loop; #1247, `tests/arch_bench_ab_1107.rs`); after the six it dispatches `macos-arm64.yml`, the suite on a hosted arm64 macOS runner, which no tag's run calls and which gates nothing (#792, `tests/arch_ci_macos_arm64_leg_792.rs`); each wait is at least the longest of its workflow's last twenty dispatched runs on `main` (`bench.yml`'s of its build-only runs, the only form the week dispatches) and a fifth more, and its issue's job, holding `actions: read` and `issues: write` alone, reads again a run whose wait gave up and counts it by what it finds then (green on `success` alone, red on any other conclusion, red and said `still in progress at the report` when unfinished; #1787); until then it runs nothing.

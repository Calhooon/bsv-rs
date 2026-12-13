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
   both in the Test Suite's plan step; the check alone has passed where the plan step then
   failed. If the second fails on "the writer rewrote", run the script with no flag (the
   writer), read the row it rewrote and commit it. The rows themselves are one file each
   under `tests/rows/` (`tests/CLAUDE.md`, "Files").
3. **The spelling check reads names as well as text.** The plan step runs
   `typos --config _typos.toml` at the version `.github/typos-requirements.txt` pins, over
   file names and contents outside the paths `_typos.toml` leaves out; run that version on
   your final tree (in a virtual environment of your own), and the TOML check's two
   commands the same way (root guide, rule 7). A slug, a test's name or a file's name is
   made of dictionary words, and a possessive is never written as a plural without its
   apostrophe: reword it. A name is the hardest text to change once
   it has landed.
4. **Main's protection requires six checks**: `Test Suite (ubuntu-latest, stable)`, `lint`,
   `checks`, `dependents`, `semver` and `sibling-judge`, and every landing goes through
   main's merge queue, which runs them again on the group's head, the very tree that
   merges (`RELEASING.md` step 25; the judge's sweep verifies the queue's ruleset).
   `sibling-judge` refuses a head that is behind `main` at the moment it is judged; the
   rebase answers it. It is a required check,
   never an optional one. What each event runs is the root guide's rule 7; the two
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
   target. The hosted 32-bit job of `features.yml`, which runs on a dispatch and not on a
   pull request, must run such a test before the change lands, and the change says so: a
   table that was only type-checked for a target can still be wrong there.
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
    `Migration:`, which the plan step judges. A branch older than the fragments that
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

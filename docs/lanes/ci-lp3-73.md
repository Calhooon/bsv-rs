# CI speed, loop three: the reads share the lane's build (#673)

The speed line's loop three, its row on the reads (`docs/lanes/ci-speed-3.md`,
the row #673; `docs/lanes/ci-speed-2.md`, "The four loops"). Loop two is closed
("Loop two closed", `docs/lanes/ci-speed-2.md`). Base: `origin/beta` at
`5d26f6c6`. A process change for the lanes that build and read a pull request;
no workflow, script, test or source file moves. On `beta` alone: the stable
line takes emergency fixes only.

## What was slow

A cold read of a pull request (the reading that runs the gate on the head it
reads) built the whole gate in a scratch copy of its own, in a target dir of
its own: every dependency and the crate, under clippy, `check`, the test
profile and the docs, though the lane that wrote the head had built the same
commit minutes before. The recorded cold read was 16m49s (#660, the Studio,
`docs/lanes/ci-speed-2.md`, "The four figures, before"), and 10 to 16 minutes
at the close of loop three's rows one and two; reads without cargo 3 to 7
minutes. Every other reading of the same head (the rule, the adversarial and
the strength readings) that ran a test built it again.

## The rule

1. **One target dir per pull-request head.** When a lane makes its head
   commit, its last gate runs with
   `CARGO_TARGET_DIR=/Volumes/Lanes/targets/bsv-rs/<head sha>`, the full
   40-digit sha of `git rev-parse HEAD`. A fold makes a new head and a new dir;
   the dir of the head it replaced is removed then.
2. **Every reading of that head reads that dir, in the lane's worktree, in
   place.** Before each cargo command a reading checks that
   `git -C <worktree> rev-parse HEAD` is the dir's name and that
   `git -C <worktree> status --porcelain` prints nothing; if either fails it
   builds in a dir of its own and says so. It writes no file of the worktree.
   The path matters: cargo keys a path package's artifacts by its source path
   and its files' times, so a copy of the same commit at another path rebuilds
   the crate (the measurement below: 152 s against 48 s).
3. **Never across heads.** A dir is named by one sha and read only at that sha.
   A stale library artifact shared between two heads once made a test on the
   newer head fail in the very pattern of a RED; a dir named by the head cannot
   be read at another one by rule 2's check.
4. **A plant or a RED copy keeps its own dir.** A reading that plants a test,
   and every scratch copy built to watch a test fail without the change, use
   `/Volumes/Lanes/targets/<lane>-<suffix>`, never the head's dir, and remove it
   before their report.
5. **Removed at the landing.** The head's dir is removed with the lane's
   worktree when the pull request lands or is closed (about 1.7 GB a head at
   the gate below; finished lanes' dirs once filled the lanes volume).
6. **Concurrent readings are safe.** Cargo locks the artifact directory while
   it builds and releases it to run the tests: two readings of one warm dir at
   once each ran in 1 s, one of them printing
   `Blocking waiting for file lock on artifact directory` for the build check
   alone. The per-host builder limits still count each reading that builds.

The line for the lane briefs, in their words:

> The head's target dir: after your last commit, run your gate with
> `CARGO_TARGET_DIR=/Volumes/Lanes/targets/bsv-rs/$(git rev-parse HEAD)` and
> leave it; a reading of your head runs its cargo in your worktree against that
> dir, after checking that `HEAD` is the dir's name and the tree is clean;
> a plant or a RED copy uses its own dir; the head's dir goes with the worktree
> at the landing.

## The measurement

One reading's cargo part, measured on the Studio, not the box (the
rule names the box's path; the Studio mounts the same volume layout), `CARGO_BUILD_JOBS=4`, one
cargo at a time, the one-minute load 1.5 to 3.1, at `5d26f6c6`, on
2026-11-30 04:04Z to 04:15Z. The gate: clippy `+1.100.0 --all-targets
--all-features -D warnings`; `cargo check --all-targets --all-features`;
`cargo test --features "full,http" --lib transaction::`; `--test 'arch_*'`;
`--test fixtures_replay`; `--test readme_examples`;
`RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features`. The script
and its logs are `/Volumes/Lanes/out/bsv-rs/ci-lp3-73/` (`gate.sh`,
`run-<label>/summary.txt`). Seconds per step, the units compiled in brackets:

| Step | Cold (a reading's own dir, before) | The head's dir, in place (after) | The head's dir, a copy at another path | In place again, after that copy |
| --- | --- | --- | --- | --- |
| clippy | 45 (251) | 1 (0) | 30 (1) | 0 (0) |
| check | 44 (251) | 0 (0) | 29 (1) | 1 (0) |
| lib, `transaction::` | 57 (216) | 19 (0) | 39 (1) | 19 (0) |
| `arch_*` | 48 (1) | 26 (0) | 48 (1) | 27 (0) |
| `fixtures_replay` | 2 (1) | 1 (0) | 2 (1) | 1 (0) |
| `readme_examples` | 0 (1) | 0 (0) | 0 (1) | 0 (0) |
| doc | 8 (29) | 1 (0) | 4 (1) | 4 (1) |
| **Total** | **204** | **48** | **152** | **52** |

So a reading of the head's dir in place spends only the tests' running time
(48 s, every unit `Fresh`); a copy at another path rebuilds the crate under
each profile (the dependencies are kept); the copy's artifacts sit beside the
lane's and evict none of them but the docs (the last column compiles nothing
but the docs, which `target/doc` holds once for every path: 4 s again in
place). The gate passed in every column
(247 `arch_*` tests, 0 failed).

## The loop's five figures

| Figure | Before | After |
| --- | --- | --- |
| A PR's CI wall clock | 5m06s whole on a cache hit (41646365090), 8m00s on a miss (`docs/lanes/ci-speed-3.md`) | unchanged: no workflow line moves |
| The queue wait | 1 to 29 s | unchanged |
| The nightly's length | 2h28m (41579707627) and the complete run at the cap of six (`docs/lanes/ci-speed-7.md`) | unchanged |
| A cold read's length | 16m49s (#660), 10 to 16 minutes over loop three's reads; its cargo part on the gate above 204 s on a quiet Studio | the cargo part 48 s in place (156 s saved on the gate above; the saving grows with the load and with the units a code change reaches); the whole read's length from the next read under the rule |
| The landing latency | 15, 28, 100 and 156 minutes (#700, #698, #694, #691) | unchanged by this row; loop four's (#674, #675) |

## Verified here, and not

Verified: the four columns above, each run whole in the foreground; that a
reading at another path rebuilds the crate and leaves the lane's artifacts in
place but the docs; that two readings at once share a warm dir (both 1 s). Not verified:
the box itself (the figures are the Studio's, on the same volume layout); a
whole read's length under the rule (the next read's figure); the saving under
load (the 16m49s read ran beside other builders); the rule's checks as a
machine (the briefs carry them; no script in this tree runs a reading).

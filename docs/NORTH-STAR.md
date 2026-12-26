# NORTH STAR: bsv-rs

Build and verify the BSV application stack with one measured Rust implementation
on native and wasm32: a reference-parity port of the TypeScript SDK, cross-checked
against the Go SDK and the node, every public behaviour pinned by a test
([CLAUDE.md](../CLAUDE.md), [README.md](../README.md)). This page says what the
project measures, how a change is made, when it is 1.0, and where the work that
is left is listed. It holds no measured figure of its own: each cell below names
the producer that writes the figure and the artifact or file it is read from.

## The scoreboard

Measurements belong to producer outputs, never to hand-edited cells here.
The `scoreboard` job in [bench.yml](../.github/workflows/bench.yml) (on dispatch
and in the weekly run) writes one JSON document to its job summary
and `$RUNNER_TEMP/scoreboard.json`. Each record keeps its source commit, run and
artifact, or identifies a repository baseline. An available baseline is not a
measurement of the current PR. A mutation figure is a current floor only when
its producing run covers that commit. `available` means an input was collected,
not that its target passed.

| Area | What is measured or proved | Producer | Where the figure is read |
|---|---|---|---|
| Script interpreter | Throughput on the script corpus; the node's verdicts and this crate's words on the sibling's corpora | `bench.yml`'s `benchmarks` job (`script_spend`); the node oracle's judge, `sibling-run.yml`'s `raw` stage and `sibling-judge.yml`'s check `sibling-judge`, required on `main` ([tests/sibling/CLAUDE.md](../tests/sibling/CLAUDE.md)) | `benches/baseline.json` and the run's `benchmark-evidence-*` artifact; `tests/sibling/column.json` at the commit `tests/sibling/PIN` names, and the judge's check on each pull request |
| BEEF streaming reader | Throughput, and the memory line by body size | `bench.yml`'s `benchmarks` job (`beef_stream`, `beef_stream_memory`, judged by `tools/bench-compare`) | `benches/baseline.json` (`benchmarks` and `memory`) and the run's `benchmark-evidence-*` artifact |
| Merkle path verification | Paths of one block, verified and folded | `bench.yml`'s `benchmarks` job (`merkle_path`) | `benches/baseline.json` and the run's `benchmark-evidence-*` artifact |
| Signing and verification | Multi-input signing and verification | `bench.yml`'s `benchmarks` job (`transaction_sign_verify`) | `benches/baseline.json` and the run's `benchmark-evidence-*` artifact |
| Wallet wire codec | Encoding and decoding every call's request and result | `bench.yml`'s `benchmarks` job (`wire_codec`) | `benches/baseline.json` and the run's `benchmark-evidence-*` artifact |
| wasm32 | Every consumer's feature slice builds; each slice's size against its budget | builds: `features.yml`'s `wasm32-slices` job, one cell per consumer, and the combined slice in `ci.yml`'s `checks`, every wasm32 row of `docs/dependents.lock` one slice's set (`tests/arch_wasm_slices.rs`); sizes: the same job measures each slice's release size through `.github/scripts/wasm_sizes.py` (the slices in `docs/wasm-budgets.json`) and, beside it, the size a Worker can reach with its bytes by crate (the probe of `tools/wasm-probe/`; the combined slice's from the job `wasm32 (combined) sizes`); budgets: each slice's probe size, raw and gzip, held by `wasm_sizes.py check` to its ceiling in `docs/wasm-budgets.json` (the recorded figure times 1.05, rounded down, written by the script beside its record: commit, run, `rustc -V`, bytes by crate; [#1353](https://github.com/Calhooon/bsv-rs/issues/1353)), a step after the upload in both size jobs, so it runs before a tag, on the weekly run and on a dispatch of `features.yml`, and the combined slice's on every pull request, in `ci.yml`'s `checks`, its probe built under the compiler the record names, pinned by number ([#1354](https://github.com/Calhooon/bsv-rs/issues/1354)); a raise is its own pull request recording every slice again and naming each crate that grew or entered | builds: each run's job result; sizes: the record `docs/wasm-budgets.json`, read by the collector on every run as a repository baseline, and the run's `wasm-sizes-<slice>` artifacts (`wasm-sizes.json`, `wasm-attribution.json`) ([#1352](https://github.com/Calhooon/bsv-rs/issues/1352)); budgets: the check step's result (on a pull request, `checks`' step `wasm32 (combined)`), red naming the slice, the figure, the ceiling, the record and the crates that grew |
| Code health | The supply chain, each feature alone, a mutation floor per measured file | the `deny` step of `ci.yml`'s `lint`; `features.yml`'s `features`; `nightly.yml`'s `mutation-score` job ([NIGHTLY.md](NIGHTLY.md)) | the floors: `docs/ratchets/tree.json`, read by the collector as a repository baseline; the `deny` step's log; the `features` job result; the nightly run's `mutation-summary` artifact (`mutation-summary.json`) |
| Dependents | Each listed consumer builds against the change; a break of the public surface is refused | `ci.yml`'s `dependents` and `semver` jobs, both required on `main` | the `dependents` job's summary; [DEPENDENTS.md](DEPENDENTS.md) and [dependents.lock](dependents.lock); `docs/public-surface.txt` |
| Identity and framing | Every reader door, found by signature, has a framing row; no type that caches or indexes has a public field it derives from; the fuzz targets of the types that keep a cache round-trip through the fields ([the record](design/843-identity-and-framing.md)) | the Test Suite of `ci.yml` (`tests/arch_reader_doors_framing_843.rs`, `tests/arch_owned_fields_843.rs`, `tests/arch_field_writes_843.rs`); `nightly.yml`'s `fuzz` job (`fuzz_transaction_parser`, `fuzz_beef_parser`, `fuzz_script_parser`) | the Test Suite's result on each pull request; the nightly run's fuzz job result |

The `test`, `lint` and `checks` jobs of `ci.yml` and `msrv.yml`
provide checks and logs; they publish no figure. The scoreboard is a
collector, not a substitute for their gates.

Collector inputs are deliberately small: benchmark artifacts named with `bench`
containing `benches/baseline.json` or `baseline.json`; ratchet artifacts named
with `ratchet` containing `ratchets/tree.json`; wasm artifacts
named with `wasm` containing `wasm-sizes.json`; and mutation artifacts named with
`mutant` or `mutation` containing `mutation-summary.json`. Paths may have a
directory prefix. Repository baselines (`benches/baseline.json`,
`docs/ratchets/tree.json`, the mutation floors, and `docs/wasm-budgets.json`) are collected separately. The collector reads artifacts
from its own run only, so the nightly run's `mutation-summary` stays in that
run and is read there. This avoids treating an earlier run as the current
PR's mutation score and preserves the reusable release workflow's existing
read permissions.

When a producer lands, add its job to `scoreboard.needs`, publish its JSON using
the convention above (or update the collector to the actual name), and update
the relevant cell. Do not transcribe a run's numbers into this page.
The collector fails on malformed available JSON or an input read failure;
an absent artifact or baseline remains `not yet measured`.

## The line

`main` is the one line. Work starts in a worktree from `origin/main` and lands
on `main` through a reviewed pull request, its required checks green;
releases are tagged from `main`. Branch protection, the required checks and
release tags are [RELEASING.md](../RELEASING.md)'s, and so is the record of
the line's readers: the reader the workflows once sourced is removed (#1357),
and the node oracle's judge (`sibling-run.yml`, `sibling-judge.yml` and
`.github/scripts/sibling_judge.py`) holds the commit and reads it until its
own change of that issue. A prerelease tag is not admitted to the stack's line. Neither this page nor a
green collector authorizes a release or a pin move.

## The loop

1. Take one open issue into its own worktree from `origin/main`. Return the
   change, the proof, and evidence of what stayed identical: fixture diff,
   conformance output and benchmark delta as applicable.
2. A separate review reads the diff and the issue cold. Keep each pull request
   to one concern. A refactor carries no behaviour change; an intended
   behaviour change updates its fixture in its own commit.
3. Merge cold-path work on green CI. A hot-path change also needs the pinned
   conformance run, the mutation floor, and adversarial review. The node
   oracle's judge (`sibling-judge`) reads every pull request into `main`: the
   node's verdicts with no waiver, this crate's words against
   `tests/sibling/column.json`; a reviewed behaviour change re-records the
   column in its commit with a witness.
4. Run mutation and fuzz on demand (the complete mutation run is no part of a
   release, `RELEASING.md` step 3); the
   weekly run builds the benches and runs the scoreboard, and a speed claim is
   measured by the counts of `speed-stage1.yml`. A survivor,
   crash or regression becomes an issue and a replayable witness.

Every claim carries its command and output tail: `[X]` means run, `[D]` means
told or proposed. A missing run is not a pass. The gates and the rules no
check can hold are in [CLAUDE.md](../CLAUDE.md).

## BRC-100

The interface and wallet protocols use BRCs `5119a9b` (2026-10-19),
read by `git show` or the equivalent pinned source, never an uncommitted
working copy: [BRC-100](https://github.com/bsv-blockchain/BRCs/blob/5119a9b/wallet/0100.md).
Public fixtures bind the protocol ([FIXTURES.md](FIXTURES.md)). A change to its
shape is decided on its issue before it lands.

## The dependents

The pin and feature ledger is [DEPENDENTS.md](DEPENDENTS.md) and the build
matrix [dependents.lock](dependents.lock). Do not copy the changing pin ledger
here. The `dependents` job and the semver guard gate pull requests where the
consumer's pin permits; a passing subset does not cover older pins. The canary
and re-pin policy is [RELEASING.md](../RELEASING.md)'s.

## What is decided on its issue

The public API's shape, a wire shape, a pin, any release and any spend from a
wallet are decided on their issue, and the decision is recorded there before
the change lands.

## Staying in line with bsv-stack-lean

These are reference pointers at the commits read on 2026-10-23, not new pins
for a consumer or a restatement of machine rules:

| Reference | Read-only pointer at the recorded commit |
|---|---|
| Stack constitution and programme | [NORTH-STAR.md](https://github.com/Calgooon/bsv-stack-lean/blob/13e1fa5d748b44da29e8dbf575bf9894825dfebc/NORTH-STAR.md) |
| Six tests and lane proof discipline | [docs/BSV-NORTH-STAR.md, section 4](https://github.com/Calgooon/bsv-stack-lean/blob/13e1fa5d748b44da29e8dbf575bf9894825dfebc/docs/BSV-NORTH-STAR.md#4-the-six-tests), [docs/lanes/l2-README.md](https://github.com/Calgooon/bsv-stack-lean/blob/13e1fa5d748b44da29e8dbf575bf9894825dfebc/docs/lanes/l2-README.md) |
| SDK and streaming BEEF | [lean/Sdk.lean](https://github.com/Calgooon/bsv-stack-lean/blob/13e1fa5d748b44da29e8dbf575bf9894825dfebc/lean/Sdk.lean), [BEEF charter](https://github.com/Calgooon/bsv-stack-lean/blob/13e1fa5d748b44da29e8dbf575bf9894825dfebc/docs/charters/beef-of-any-size.md), [lean/BeefOfAnySize.lean](https://github.com/Calgooon/bsv-stack-lean/blob/13e1fa5d748b44da29e8dbf575bf9894825dfebc/lean/BeefOfAnySize.lean) |
| SDK event findings and their witnesses | [docs/MATRIX.md](https://github.com/Calgooon/bsv-stack-lean/blob/13e1fa5d748b44da29e8dbf575bf9894825dfebc/docs/MATRIX.md) |
| Wallet, broadcaster, messaging and auth | [wallet charter](https://github.com/Calgooon/bsv-stack-lean/blob/13e1fa5d748b44da29e8dbf575bf9894825dfebc/docs/charters/wallet.md), [broadcaster charter](https://github.com/Calgooon/bsv-stack-lean/blob/13e1fa5d748b44da29e8dbf575bf9894825dfebc/docs/charters/broadcaster.md), [messaging/auth charter](https://github.com/Calgooon/bsv-stack-lean/blob/13e1fa5d748b44da29e8dbf575bf9894825dfebc/docs/charters/messaging-auth.md) |
| Script oracle and corpus | the sibling `Calhooon/bsv-script-lean` at the commit [tests/sibling/PIN](../tests/sibling/PIN) names ([tests/sibling/CLAUDE.md](../tests/sibling/CLAUDE.md)) |

Judge each proposal against T1 to T6 at those pointers. The scoreboard's source
records reduce trusted claims (T5); fixture, conformance and mutation runs make
them replayable (T6).

## The road to 1.0

1.0.0 is a promise that a caller's code keeps building and keeps its answers
until a 2.0. It is tagged when all three of these hold, each a check and none a
date (the owner's word of 2026-12-26; GitHub's milestone "1.0.0"):

1. **A node runs on it.** A block-validating node built on this crate validates
   mainnet blocks on a published release, with no patch of this crate and no
   second copy of a consensus rule this crate holds.
2. **Every consumer is on the line.** Every consumer listed in
   [DEPENDENTS.md](DEPENDENTS.md) runs in production on that release's minor,
   none pinned back.
3. **Thirty quiet days.** For thirty days no release changes an answer or breaks
   a caller: the `semver` job's verdict on each release, and no changelog entry
   whose `Migration:` paragraph says anything but `none`. An additive patch does
   not restart the count.

Before the count starts, one last release that breaks callers clears what is
already known to be owed: each legacy accept window and each stated divergence
the project means to close, removed or kept by a written decision. Until 1.0.0
a 0.x minor may break a caller, and says so in its changelog entry with the
one-line migration.

## What is left

The work that is left is the open issues of the open milestones; each
milestone's page lists them and states its exit:

- [0.9.2](https://github.com/Calhooon/bsv-rs/milestone/11): the next patch release of the 0.9 line.
- [No warnings](https://github.com/Calhooon/bsv-rs/milestone/12): every analyzer prints nothing, and each one is a CI gate.
- [Code health at target](https://github.com/Calhooon/bsv-rs/milestone/13): the code's size and shape at their targets.
- [The speed loop](https://github.com/Calhooon/bsv-rs/milestone/14): every scoreboard row moves only by a change measured A against B and guarded by the parity vectors, the conformance corpus and a differential.
- [wasm32 size budgets](https://github.com/Calhooon/bsv-rs/milestone/15): CI builds every named wasm32 slice within its size budget.
- [One line, true records](https://github.com/Calhooon/bsv-rs/milestone/16): the repository describes itself truly with `main` as its one line.

A new finding is filed as an issue with its witness and placed in a milestone.
The milestones' order is not a dependency: each issue states what it waits on.

## History

This page was written on 2026-10-23 as the plan of a programme of six phases,
the issues #75 to #100 under the epic #101. The phases are replaced by the
milestones above. Closed: the oracle (#75 to #84), the structure (#85 to #89),
#95, the hardening (#97 to #100) and the epic. Still open, each in a milestone
above: the speed issues #90 to #93 (the speed loop), #94 (0.9.2) and the size
budgets #96 (wasm32 size budgets). The programme's designs are under
[design/](design/README.md). The 0.9.0 release merged the prerelease line into
`main`, which has been the one line since.

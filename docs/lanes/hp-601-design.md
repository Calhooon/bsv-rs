# #601 (read a script in place): the design record

Started from `origin/beta`'s tip on 2026-11-30 (#1129 landed). A design document: it
adds `docs/a8/design-601-read-in-place.md`, this record and a `Docs` entry in the
changelog; no line of `src/` and no test (nothing a caller sees changes).

## What was read

- Issue #601 whole with its three comments (the sibling as the third oracle; the two
  candidates rejected on 2026-11-01, an arena and an allocation-free parse as then
  stated), #90 and #514.
- Pull request #1151 (open): its diff of `script.rs`,
  `chunk_budget.rs`, `spend/mod.rs` and `spend/limits.rs`. The design stands on it.
- This crate: `src/script/CLAUDE.md`, `script.rs`, `push_bounds.rs`, `p2sh_redeem.rs`,
  `spend/` (the step loop, `flow.rs`, `crypto.rs`, `script_code.rs`, `push.rs`,
  `stack.rs`, `limits.rs`, `pre_genesis.rs`), `transaction/spending.rs`'s
  `judge_input`, `transaction/beef/link_weight.rs`.
- The node at bitcoin-sv v1.2.3 `6504a3aff`: `script.h` `GetOp`/`GetOp2`,
  `interpreter.cpp` `EvalScript`'s walk and its scriptCode.
- The sibling at `bsv-script-lean@387dab35`: `Machine.lean` `getOpTail`, the
  scriptCode and separator theorems of `Sighash.lean` and `Properties/Sighash.lean`,
  the count theorems of `Properties/Resources.lean`.

## What was done

A scratch branch (in its own worktree, never pushed) replaced the chunk path with a
cursor over the scripts' bytes for every script, in three variants: the bytes cloned
into `Spend`; the bytes held as `Arc<[u8]>` inside `Script` (which changed `Script`'s
size and with it the BEEF link-heap onsets: one test of `tests/beef_link_bound.rs`
failed, so the design keeps `Script`'s layout); and the bytes moved out of the owned
script, the design's. On the last variant the library's unit tests, the script and
conformance binaries (the corpus and the node's fixtures present, their pinned totals
unchanged), the transaction and BEEF binaries, and a differential of 13,620 answers
over the two `Spend` fuzz corpora under ten modes all agree with the base; a
hand-built script whose chunks are not its bytes' parse does not, which is why the
design keeps such scripts on the chunk path. The agreement counts and the commands
are in the design document; the heap and time measurements are recorded with the
build's pins.

The spike's patch and its harness files are kept outside the repository; neither
lands, and the build reproduces the agreement from the runs the design lists.

## How the design was strengthened

The design was examined along three concerns, simplicity, risk and adversarial
robustness, and strengthened on each: the stepwise differential (not a final-answer
one) is the gate, comparing the scriptCode bytes over valid-signature inputs through
`judge_input` and under a pre-Genesis tip; the walker-equivalence property covers all
three walker functions; a selector routing test and a safety pin keep the verify path
on the Bytes program and every other script on the Chunks program; row 23's count walk
is pinned to the crossing-point figures; the live parser rewrite is split out of the
earliest build step and deferred; a marker proves the Bytes path ran in every
differential run.

## Not done

- A dedicated benchmark host: it measures a pushed commit, and the spike was not
  pushed; the build measures time there.
- The sibling's harness column with the spike: run by the build, flag on and off.
- The selector: the spike read every script in place; the selector is the design's,
  measured by the build.

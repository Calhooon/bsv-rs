# Glossary

The guides (every `CLAUDE.md`) and the pages beside them use a few words in a sense of their
own. This page says what each one means here, in the order of the alphabet. A word that means
what it means everywhere else (a function, a test, a feature) is not listed.

The page is read as the guides are: `.github/scripts/guides_check.py` holds every file and item
it names to the tree, and `tests/arch_guides_1331.rs` holds its size.

## Bitcoin terms

**BEEF.** A transaction bundled with the transactions it spends, back to ones that carry a
proof of inclusion in a block, so a receiver can check it without asking a node (BRC-62). An
Atomic BEEF (BRC-95) names one subject transaction in a header before the bundle. The type is
`Beef`, under `src/transaction/beef/`.

**BRC.** A Bitcoin Request for Comment: a numbered standard of the BSV ecosystem (BRC-42 key
derivation, BRC-62 BEEF, BRC-100 the wallet interface). A guide cites one as `BRC-<n>`.

**BUMP.** A merkle path in the form BRC-74 gives it: the hashes that link one or more
transactions to the merkle root of their block. The type is `MerklePath`.

**Sighash.** The digest a signature signs: the transaction with parts left out or kept as the
signature's flags say. Computed by `compute_sighash`.

## Words of this crate

**Cell.** One combination in a set of runs that a table or a matrix spells out: one feature
set on one target, one input shape under one flag word, one job of a workflow's matrix. "The
Linux stable cell" is the test job on Linux with the stable compiler.

**Census.** A count of every instance of a thing in the tree, made by a run, with the command
that shows it: the witnesses of the Send rule (`tests/arch_send_rule_843.rs`), the vectors of
the conformance corpus by class (`tests/conformance_scripts.rs`). A census total that moves is
a finding to explain, not a number to update.

**Divergence.** A behavior of this crate that differs, on purpose, from the TypeScript SDK, the
Go SDK, the node or a BRC. Every one is a row of `docs/DIVERGENCES.md`.

**Door.** A public entry point: a function or method a caller outside the crate can reach. "A
reader door" takes bytes or text and returns one of this crate's types (`Transaction::from_hex`,
`Beef::from_binary`). "Every door of the same shape" means every public function that takes
the same kind of input, found by its signature, not one function alone.

**Fold.** A second (or later) round of changes to an open pull request, made after a review
read it. "#869's second fold" is the second such round on the work of #869. In
`.github/scripts/changelog_fragments.py`, `fold` is also the command of a release's pull
request that gathers the changelog fragments of `changelog.d/` under the release's heading.

**Fragment.** A changelog entry in a file of its own under `changelog.d/`, written by a change
in place of an edit to `CHANGELOG.md`, so that two changes never edit one line.

**The line.** The branch a release comes from, with the releases made from it. Today there is
one line, `main`. Before the 0.9.0 release there were two, `main` (the stable 0.8 releases)
and `beta`, and an older guide sentence that says "both lines" means those two.

**Oracle.** An independent implementation whose answers a test compares with this crate's.
"The node oracle" is the sibling `bsv-script-lean` (below): the node's consensus rules written
as a definition that runs, which judges this crate's script verdicts in the `sibling` job of
`ci.yml` and in the judge of `.github/workflows/sibling-judge.yml` (its raw run on a pull
request is `.github/workflows/sibling-run.yml`, which judges nothing). The node's own script
fixtures are read in place from a bitcoin-sv checkout (`$BSV_NODE_DIR`).

**Pin.** A test that fixes one behavior, value or text so that a change to it fails the test:
"pinned by `tests/front_page.rs`". A pinned count (a class total, a test count) moves only in a
commit that says why. A pin also means a fixed version or commit of another repository (the
corpus's `ts-stack` commit, `tests/sibling/PIN`).

**Ratchet.** A counter of the code that may fall but not rise: lines over a file's limit, lint
allowances, duplicated code. `tools/ratchet/run --check --base BASE` measures the tree and its
base and refuses a total that rises; no file holds a count. `docs/RATCHETS.md` lists each counter.

**Red before.** Every fix lands with a test that failed on the code before the fix (the test is
red there, green after). The proof is a run of the new test on a copy of the tree with the fix
taken out.

**The reference.** The TypeScript SDK, `@bsv/sdk` (its newer packages in the `ts-stack`
repository), which this crate follows for wire formats, verdicts, derivations and error text.
The Go SDK is the second source it is checked against. "At the reference's head" means at that
repository's newest commit.

**Row.** One line of a table that a check reads. Each integration test binary has its row in a
file of its own, `tests/rows/<stem>.md`; each Python test its row in
`tests/script_rows/<stem>.md`; each divergence its row in `docs/DIVERGENCES.md`. An allowlist in
an architecture test is a list of rows too, each with its reason.

**Sibling.** A separate repository written to check this one, in the Lean language:
`bsv-script-lean` (the node's script rules, the node oracle) and `bsv-stack-lean` (the BEEF
reader). `tests/sibling/` holds this crate's recorded answers on the sibling's corpora and the
sibling commit read (`tests/sibling/PIN`); its guide is `tests/sibling/CLAUDE.md`.

**Slice.** One set of features built for one target, most often `wasm32-unknown-unknown`: "the
combined wasm32 slice" is the build with `auth,wallet,transaction,overlay,socketio,wasm`. It
and `full,wasm` are built by the `checks` job of `ci.yml`; the other slices run in
`.github/workflows/features.yml`.

**Vector.** A recorded case of input and expected output, shared byte for byte with another
implementation or written by its recorder (`tests/vectors/`). A vector is never edited by hand
to make a test pass.

**Witness.** A value or a small piece of code whose existence proves a property. A Send
witness under `src/send_rule/` is a function that compiles only when a public future is `Send`;
"#378's witness" is the input that showed the defect of #378, kept as a test case.

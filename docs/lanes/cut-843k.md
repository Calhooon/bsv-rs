# cut-843k: the checks #843 decided and nothing built, and the records brought up to date

Part of #843. Built on `beta` at `07757456` on 2026-12-01; the stable line takes
emergency fixes only, so nothing here is ported to it. No public item of the crate
changes: this is tests, a workflow, a script, a checked-in text and documents, with two
rustdoc notes under `src/`. No wire byte, verdict, error text or vector moves.

Six things #843 decided were not built on the base (read at `cbff0363`; `beta` had moved
by one commit, #1044's broadcaster refactor, which touches none of them):

| What was decided | Where | Built here as |
|---|---|---|
| The FRAMING law enforced in CI: an architecture test over every reader door, found by signature, each door a row (whole, or prefix by name) | the record's section 2 | `tests/arch_reader_doors_framing_843.rs` |
| A rustdoc line on `Beef::merge_bump` that points to the caller's own check | the decisions of 2026-11-15, item 3 | the door's rustdoc (`MerklePath::compute_root`, then the chain tracker) |
| The rustdoc of `Beef::find_transaction_for_signing` says the copy is detached, that templates are set on the copy, that the BEEF's bytes are the old ones until `edit_tx` | the same, item 4 | the door's rustdoc |
| The wasm32 surface under the semver check | "what nothing pins today", 2026-11-17 | a second run of the tool in `ci.yml`'s `semver` step |
| A parameter or field retype | the same | `docs/public-surface.txt`, `.github/scripts/public_surface.py`, `tests/arch_public_surface_843.rs` |
| An `api-break` label after 0.9.0 | the same | the label bound to `BREAKING_LINE` in the `semver` step |

No reference implementation decides a test, a workflow or a rustdoc note; the one
reference fact used is the name of the prefix door, `from_reader`, the reference's
`fromReader` (the record's section 2).

## The class table

Every place the six decisions reach, found by `git grep` on the base.

| Place | Count | Class |
|---|---:|---|
| Reader doors found by signature in the public surface (a `pub fn` without a receiver over `&[u8]`, `&str` or `&mut Reader` returning its own type; a `parse*`, `decode*`, `read_*`, `from_*`, `try_from*`, `new_from_*` over those, a `Vec<u8>` or a `String`; a method named `parse_*`, `decode*`, `read_*`; `FromStr`, `TryFrom`/`From` over borrowed bytes or text, `TryFrom<Vec<u8>>`, `TryFrom<String>`, a hand-written `Deserialize`) | 142 | built here: each a row |
| Doors that read a frame on the way to another answer and match no signature (`sighash::compute_sighash_from_raw`, `transaction::verify_input`; since the fold the signed message's `verify`, the encrypted message's `decrypt`, `compat::ecies::electrum_decrypt` and `bitcore_decrypt`, `WalletWireProcessor::process_message`; since the pull request's fourth commit `SymmetricKey::decrypt`, `compat::ecies::decrypt_single`, `decrypt_single_base64`, `decrypt_shared_base64`, `compat::bsm::verify_message`, `recover_public_key_from_signature`, `verify_message_der`) | 14 | built here: rows by name, probed |
| of the 156 rows: whole, probed in the test (the writer's input read, the same with one more byte or character refused) | 75 | built here |
| whole, by a named test of another file (`HttpRequest::from_payload`, `HttpResponse::from_payload`, `Transaction::parse_script_offsets`) | 3 | already so; the test's name is looked for |
| whole, every byte or character the value (a script's bytes, a number's digits, a name compared whole, a hand-written `Deserialize` under the format reader's frame) | 47 | already so; the reason is the row's |
| prefix (`from_reader` of `BlockHeader`, `Beef`, `BeefTx`, `MerklePath`, `Transaction`; `from_var_int`) | 6 | already so; each says so in its signature |
| no reader (a URL kept, a seed, a name looked up, typed values, a getter) | 25 | not of this class (the reason is the row's) |
| The cursors' own `read_*` methods (`Reader` 15, `WireReader` 45) | 60 | already so: prefix doors by their type's name, counted, no row each |
| Types with a derived `Deserialize` | 101 | not of this class: serde hands the type one parsed value; the buffer's frame is the format reader's, which refuses a character after the value |
| The fuzz targets | 31 | not of this class: the round trip through the fields is the record's next line, built for the three types that keep a cache |
| `ci.yml`, the `semver` step, a pull request into `beta` | 1 | built here: the wasm32 run, the label's bound |
| `ci.yml`, the `semver` step, any other base | 1 | built here: the wasm32 run (no label there) |
| `ci.yml`, the Test Suite's plan step | 1 | built here: the snapshot's check and the script's tests |
| `ci.yml`, `semver tool cache` | 1 | not of this class: it installs the tool and compares nothing |
| `release-checks.yml`, the tag's `semver` | 1 | built in the fold: the wasm32 run, in ci.yml's form |
| `features.yml`, the other five wasm32 slices | 5 | not of this class: builds, no comparison of a surface |
| `tests/front_page.rs`, the README sentence's pins | 1 | already so: the lines it requires stand |
| Documents that say a green `semver` is no evidence for a retype, or describe the label (`README.md`, `RELEASING.md` step 2, `docs/ARCHITECTURE.md`, `docs/DEPENDENTS.md`, the root `CLAUDE.md`, `ci.yml`'s comment, the semver guard's header) | 7 | built here: each now names the snapshot and the label's bound |
| `Beef::merge_bump`, `Beef::find_transaction_for_signing` | 2 | built here: the rustdoc |
| The record's lines that said decided, not built (`docs/design/843-identity-and-framing.md` sections 2, 5 and 9; `docs/NORTH-STAR.md`) | 13 | built here: each says built with its pull request or test, or withdrawn |

## FRAMING: every reader door has a row

`tests/arch_reader_doors_framing_843.rs` reads the doors from `docs/public-surface.txt`
(below), so the list of doors is the sources', held on every pull request, and never a
list of names kept by hand. A door found with no row fails the test and prints the row
to add; a row whose door is gone fails; the class counts are pinned, so a row moved from
one class to another is a change of that line in the same diff.

A whole door classed `Probed` is run: `tests/support/reader_door_probes_843.rs` gives
each of the 75 an input this crate's own writer made (a literal is read once and written
back, so the bytes probed are the writer's) and the same input with one more byte or
character. Every one of the 63 the change opened with read the writer's input and refused
the longer one on the base, and so did the five the fold added by name and the seven the
pull request's fourth commit added: the test found no door that reads a prefix without
saying so.

A prefix door says so in its signature, and the test reads that: its name carries
`reader` or `prefix`, it takes the cursor (`&mut Reader`), or it returns the count it
read. `from_var_int(bytes: &[u8]) -> Result<(u64, usize)>` is the one door that says it
by its return alone.

RED, each on a scratch copy:

- a planted `pub fn from_planted_bytes(bytes: &[u8]) -> Result<Self>` on `Txid`, the
  snapshot regenerated: 1 of 6, `a reader door with no framing row: add
  ("transaction/txid.rs", "Txid::from_planted_bytes", <class>)`;
- `sighash::parse_transaction`'s refusal of a byte after the transaction removed: 1 of
  6, `parse_transaction` and `compute_sighash_from_raw` each `read an input with one
  more byte or character after its frame`;
- `Transaction::from_reader`'s row classed `Probed`: 3 of 6 (no probe for it, the prefix
  count 5 where 6 is pinned, the class counts).

Not seen, stated in the test's header: a door that reads a frame on its way to another
answer and is not listed by name; a derived `Deserialize`; a value inside a length-prefixed field of a frame, which
a plus-one-byte probe on the outer frame does not reach.

## The public surface as a checked-in text

`cargo-semver-checks` 0.51.0 has no lint for a parameter, a field or a return whose type
changes. `docs/public-surface.txt` is every item the sources declare `pub`, one a line
with its whole signature: 4,787 lines over 246 files (4,772 before the fold read every
macro's body), four tab-separated cells (the file
under `src/`, the container with the `cfg` it stands under, the attributes a caller
observes, the item).

The writer is `.github/scripts/public_surface.py`. It reads the sources as text: the
module tree walked from `src/lib.rs` (a `#[path]` followed, a `#[cfg(test)]` module and a
`#![cfg(test)]` file left out), comments dropped, no function body read, white space
folded and a trailing comma dropped, the lines sorted. It was chosen over rustdoc's JSON
because that output needs a nightly toolchain; the script needs none, so it runs under
the stable toolchain the Test Suite uses and before any build (0.6 s on the tree).

What holds it:

- the Test Suite's plan step runs `python3 -B .github/scripts/public_surface.py --check`
  and the script's 26 tests on every pull request, before the plan and its docs-only
  exit, with no build; the check prints the lines that differ and the one command that
  writes the file, `python3 -B .github/scripts/public_surface.py`;
- `tests/arch_public_surface_843.rs`, the Rust suite's reading by another route for a
  run that reaches no plan step: every item of the snapshot stands in its file's source
  (white space folded as the script folds it), and each file's `pub fn` lines are as
  many as the snapshot's function lines for it;
- `tests/arch_ci_runs_every_test.rs` pins the two commands in the plan step.

RED on a scratch copy with `Beef::merge_bump`'s return retyped to `u32` in the source
alone: `--check` exits 1 naming the line removed, the line added and the command; the
Rust guard fails 1 of 3, `src/transaction/beef.rs no longer holds pub fn merge_bump(&mut
self, bump: MerklePath) -> usize`. On the base's `ci.yml` the plan-step test fails.

The bound, stated in the script: the unit is an item written `pub` (or an item of a
`pub` trait, a variant of a `pub` enum), not an item a caller can reach, so a `pub` item
of a private module is a line too; a signature a macro writes is read only where the
invocation holds the item's text; a type's meaning behind an unchanged name is not
followed. The target does not enter: an item's `cfg` is part of its line, so the wasm32
surface is these same lines read under that target's `cfg`, and no `pub` item carries a
target `cfg` (`tests/arch_send_rule_843.rs`).

## The wasm32 surface under the semver check

The tool takes `--target`. Run as the step ran it, with the feature slice of the root
`CLAUDE.md`'s rule 6, it stopped before any check (0.51.0 on 1.95.0 and on 1.98.1):

```
error: running cargo-doc on crate 'bsv-rs' failed with output:
error: output of --print=file-names missing when learning about target-specific information from rustc
command was: `rustc - --crate-name ___ --print=file-names --cap-lints=allow --target wasm32-unknown-unknown --crate-type bin --crate-type rlib --crate-type dylib --crate-type cdylib --crate-type staticlib --crate-type proc-macro ...`
```

The tool passes `--cap-lints=allow`; under it rustc prints no `dropping unsupported
crate type` warning for the two crate types that target drops, and cargo reads those
warnings to learn the target. With `RUSTFLAGS=--cap-lints=warn` on the command the run
completes:

```
Checking bsv-rs v0.9.0-beta.12 -> v0.9.0-beta.12 (assume minor change)
 Checked [   0.120s] 202 checks: 202 pass, 58 skip
 Summary no semver update required
```

and with a public function made crate-private it exits 100 (`202 checks: 201 pass, 1
fail`, `inherent_method_missing: Txid::from_display_bytes`). The step now runs the tool
twice on either base, on the host with every feature and on `wasm32-unknown-unknown`
with `WASM_FEATURES` (the guard compares it with the slice the wasm32 build of the same
file builds), and its exit is the worse of the two.

## The label bound to the line that may break

The step's one constant is `BREAKING_LINE: 0.9.0`. On a pull request into `beta` the
step reads the version from the manifest of the commit the pull request is tested on
(`git show "$baseline:Cargo.toml"`: the base's, which the pull request cannot write). A
lint failure is excused by the `api-break` label only while that version is a prerelease
of `BREAKING_LINE` (`0.9.0-...`). At `0.9.0` itself, at `0.9.1-beta.1`, at
`0.10.0-beta.1`, the label excuses nothing: the step prints one `::error::` line that
says so and ends with the tool's exit. A line that may break again is opened by changing
`BREAKING_LINE` in `ci.yml` and in the guard's pin, a change of the workflow in a pull
request of its own. A version that cannot be read excuses nothing.

`tests/arch_ci_semver_holds_beta_886.rs` pins the step byte for byte and names each rule
(`the_label_is_bound_to_the_breaking_line_and_wasm32_is_checked_843`, thirteen plants).
No test runs a shell, so the step's own text, cut from `ci.yml`, was run under stubs (a
tool whose two exits are given, a `gh` that answers the labels given, a base commit
whose manifest carries the version given):

```
0.9.0-beta.12    labels=none               host=100 wasm=0   base=beta  -> exit 100 
0.9.0-beta.12    labels=api-break          host=100 wasm=0   base=beta  -> exit 0 ::notice:: 
0.9.0-beta.12    labels=x,api-break,y      host=100 wasm=0   base=beta  -> exit 0 ::notice:: 
0.9.0-beta.12    labels=api-breaks         host=100 wasm=0   base=beta  -> exit 100 
0.9.0            labels=none               host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.9.0            labels=api-break          host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.9.0            labels=x,api-break,y      host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.9.0            labels=api-breaks         host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.9.1-beta.1     labels=none               host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.9.1-beta.1     labels=api-break          host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.9.1-beta.1     labels=x,api-break,y      host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.9.1-beta.1     labels=api-breaks         host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.10.0-beta.1    labels=none               host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.10.0-beta.1    labels=api-break          host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.10.0-beta.1    labels=x,api-break,y      host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.10.0-beta.1    labels=api-breaks         host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.9.00-beta.1    labels=none               host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.9.00-beta.1    labels=api-break          host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.9.00-beta.1    labels=x,api-break,y      host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.9.00-beta.1    labels=api-breaks         host=100 wasm=0   base=beta  -> exit 100 ::error:: 
0.9.0-beta.12    labels=api-break          host=0   wasm=0   base=beta  -> exit 0 
0.9.0-beta.12    labels=api-break          host=0   wasm=100 base=beta  -> exit 0 ::notice:: 
0.9.0-beta.12    labels=api-break          host=100 wasm=100 base=beta  -> exit 0 ::notice:: 
0.9.0-beta.12    labels=api-break          host=100 wasm=1   base=beta  -> exit 1 
0.9.0-beta.12    labels=api-break          host=1   wasm=100 base=beta  -> exit 1 
0.9.0-beta.12    labels=api-break          host=101 wasm=0   base=beta  -> exit 101 
0.9.0-beta.12    labels=api-break          host=0   wasm=2   base=beta  -> exit 2 
0.9.0-beta.12    labels=none               host=0   wasm=100 base=beta  -> exit 100 
0.9.1            labels=api-break          host=0   wasm=100 base=beta  -> exit 100 ::error:: 
0.9.0-beta.12    labels=api-break          host=0   wasm=0   base=main  -> exit 0 
0.9.0-beta.12    labels=api-break          host=100 wasm=0   base=main  -> exit 100 
0.9.0-beta.12    labels=api-break          host=0   wasm=100 base=main  -> exit 100
```

Required check names do not change: no job or step is added to `semver`, and
`tests/arch_workflow_pinned_sets_1034.rs` passes unedited (no key it pins moved: the
step gains no expression, permission, trigger or concurrency group).

## The two rustdoc notes

`Beef::merge_bump`: the door judges nothing; a caller that takes a path from outside
checks it before the merge with `MerklePath::compute_root` and then its chain tracker.
`Beef::find_transaction_for_signing`: the answer is a detached copy, templates are set
on the copy and the copy is signed, and every writer of the BEEF writes the entry's old
bytes until the signed transaction is put back through `Beef::edit_tx`.

## The records

- The root `CLAUDE.md` said `sighash::parse_transaction` reads the fields from the
  front; pull request #1015 made it refuse a byte after the transaction
  (`parse_transaction_refuses_a_trailing_byte_843`). Corrected, and the door is probed
  here.
- `docs/design/843-identity-and-framing.md`: each line that said decided, not built now
  says where it stands, with the pull request or the test.
- The scheduled differential against the reference was withdrawn on 2026-11-10 at about
  20:45Z, recorded in the comment of 2026-12-01 on #843
  (https://github.com/Calhooon/bsv-rs/issues/843#issuecomment-7308833171): "compute is finite,
  and a scheduled differential spends it every night whether or not a reader changed." No
  scheduled run; a reader door's parity is held by the recorded reference vectors that
  every pull request runs and by a differential run in the pull request that touches the
  door; a whole-surface differential is a dispatch before a release. The record and
  `docs/NORTH-STAR.md` say so.

## Left open, stated

- `from_var_int` is a prefix door whose name does not say so; its return does. A name
  that says so is a public change, not made here.
- The root `CLAUDE.md`'s row of #390 was read for a sentence older than the typed
  transaction id of an input; on the base it already names `ReviewActionResult.txid:
  Txid`, and nothing in it was found to correct.

## The fold

The reads of the pull request (a cold read, a rule read, a strength read) and the
decisions on it, folded in one more commit:

- `Beef::find_transaction_for_signing`'s rustdoc said the signed copy reaches the BEEF
  through `edit_tx` "or merged". A merge keeps the unsigned entry beside the signed one
  (two entries become three, and the BEEF is not the reference's after its in-place
  signing): the rustdoc says so, and so do the root `CLAUDE.md`'s row and the module doc
  of `tests/beef_signing_copy_817.rs`, whose new test
  `a_signed_copy_merged_is_held_beside_the_unsigned_entry_843` pins it (green on the base:
  no code moves).
- `Beef::merge_bump`'s note stands above its `# Returns`, names `MerklePath::verify` (the
  root for the txid, then the tracker at the path's height, an offset-0 proof under 100
  blocks deep not proven) and says that the merge makes a held entry the path holds read
  as proven until `verify_valid` judges it; `merge_transaction`'s rustdoc points to it.
- `release-checks.yml`'s `semver` runs the tool on wasm32 too, in the form of ci.yml's
  step (the slice, `--cap-lints=warn`, a prerelease's exit the worse of the two), pinned by
  `a_tag_is_checked_on_wasm32_as_every_pull_request_is_843`
  (`tests/arch_release_supply_chain_99.rs`), RED against the base's workflow (three tests
  of eight). Its comment no longer says every version of the beta line precedes a
  breaking version.
- `.github/scripts/public_surface.py` writes every macro with its body, exported or not:
  `key_args!` writes seven args types' fields, which no line held, so a retype inside it
  moved nothing. The snapshot gains 15 lines (4,787); the script's new test
  `test_a_field_retyped_inside_a_private_macro_moves_its_line` was RED on the base's
  script. Its docstring states what the wasm32 surface rests on: a `cfg` on a private
  `mod` declaration or a file's inner attribute is on no line, and the semver step's wasm32
  run alone holds that surface.
- Five doors that read a frame on the way to another answer are rows by name, each probed
  (the writer's input read, one more byte refused, on the base too): the signed message's
  `verify`, the encrypted message's `decrypt`, `electrum_decrypt`, `bitcore_decrypt`,
  `WalletWireProcessor::process_message`. The test's header says that a row's class is its
  builder's word, which the moved `CLASS_COUNTS` line alone shows a reviewer.
- The withdrawal of the scheduled differential is cited where the record, `docs/NORTH-STAR.md`
  and the changelog say it: the comment of 2026-12-01 on #843, in its words.
- The root `CLAUDE.md`'s rule 7 lists the surface's `--check` among the commands green
  before a push; the changelog entry says that a new breaking line is opened in a pull
  request whose base already carries its prerelease version.

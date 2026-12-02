# cut-96w: the wasm32 target built whole on every event, and the tests run on a 32-bit target (part of #96)

Base: `beta` at `abe6a4419e4aec24f92f56c191eb46ac45f847e1`. On `beta` alone: the stable line takes
emergency fixes only. No line of the library's code under `src/` changes (two of its unit-test
modules do, below); no wire byte, verdict or public item moves.

## The rows of #96, read again on this base

| Row | Asks | Here |
|---|---|---|
| 1 | a CI job builds the slices the workers take for wasm32 | already so (`ci.yml`'s `wasm32 (combined)` step; `features.yml`'s `wasm32-slices`) |
| 2 | a size budget per slice | not built here (the budgets are a figure this change does not hold; `docs/design/96-wasm32-budgets.md`) |
| 3 | `docs/DEPENDENTS.md` names each worker's slice | already so (its "Features and slice" column) |
| 4 | `full,wasm` on wasm32 on every pull request | built here (one line of the `wasm32 (combined)` step) |
| 5 | the arms without `http` built on every push | already so (the lint job's `full` slice, `tests/arch_ci_clippy_full_slice_1121.rs`) |
| 6 | the tests run on a 32-bit target, and a search listing the width-dependent places | built here (the `tests-32-bit` job of `features.yml`; the tables below) |
| 7 | within budget for every named slice in CI | not built here (needs row 2) |

## Row 4: where the line went, and what it costs

`storage`, `registry`, `kvstore` and `identity` (with `compat` and `totp`) are in no consumer
slice, so until this change only `msrv.yml` (a dispatch, a tag's call) built them for
`wasm32-unknown-unknown`. Two places could hold the build on every pull request:

- the `wasm32 (combined)` step of `checks`, after the combined slice's build: the dependencies
  for the target are built already, so the line compiles this crate once more. Measured on one
  host, a debug build after the combined slice's: seconds (8.6 s on one host, 11.8 s on another;
  the combined slice itself 15.5 s cold);
- the lint job's Clippy loop: that loop is native, so a wasm32 entry there builds the target's
  dependency graph a second time in another job.

The step is the cheaper place and is where the line is. The check's name does not change.

## Row 6 (a): the places under `src/` whose behaviour depends on the pointer width

Found by `git grep` on the base and, for the casts, by the compiler: `cargo clippy --lib
--all-features -- -W clippy::cast_possible_truncation`, whose lines reading "may truncate the
value on targets with 32-bit wide pointers" are exactly the casts of a 64-bit integer to
`usize`. Each place found is classified by what it does when the value passes 2^32 - 1. Not
searched: `usize` arithmetic whose sum can pass 2^32 - 1 (the readers' own rule is
`bounded_capacity` and a comparison against the bytes remaining).

### `cfg` on the target

No `cfg(target_pointer_width)` under `src/`. Six `cfg(target_arch)`, all `wasm32`:

| Place | What differs |
|---|---|
| `src/auth/peer.rs:50,60` | the handshake's timed wait: a tokio timer natively, `futures_timer::Delay` on wasm32 with `wasm` |
| `src/transaction/broadcasters/transport_fault.rs:24,29` | whether a `reqwest` send error is read as never sent: `is_connect()` natively, never on wasm32 (the fetch API does not say) |
| `src/util/time.rs:37,51` | the wall clock: `js_sys::Date::now()` on wasm32 with `wasm`, `SystemTime` elsewhere |

### A 64-bit count, length, offset or index narrowed to `usize`

The search covered every narrowing of a 64-bit count, length, offset or index to
`usize` under `src/`. Five are the places the `CHANGELOG.md` entry `Fixed: a number
read from outside is judged at full width before it is narrowed` names, the public fix
of GHSA-r8hf-7x9j-pw25. Two are word-only differences that keep their verdict on both
widths and change only the text of a refusal; they are findings 1 and 2 below.

The remaining `as usize` lines the search finds under `src/` cast a `u8`, `u16`,
`u32` or `i32` (an output index, an opcode, a push length of one, two or four
bytes, a digit count), a pointer difference inside one text, or a bit count of a
`usize`. None can pass 2^32 - 1.

### Byte budgets metered in this target's own struct sizes

A third class the search met: a budget in heap bytes divided by `size_of` of a struct that
holds pointers, so the COUNT it admits differs by width, by design (the bound is memory):
`src/script/chunk_budget.rs:92`, `script/script.rs:148`, `script/spend/limits.rs:210`,
`storage/advertisement.rs:210` (chunk headers); `transaction/beef/link_weight.rs:57,75-83`
(the BEEF link bound); `transaction/transaction.rs:47` (EF placeholder outputs, removed by
#1180 since). The tests
that pin a count compute it from `size_of` (`tests/script_chunk_*.rs`,
`tests/beef_link_form_bound.rs`, `tests/beef_link_stub_input_heap_845.rs`, and since the
32-bit run's dispatch `tests/beef_link_bound.rs`, `tests/beef_link_heap_749c.rs`,
`tests/beef_signing_bound_749c.rs` and `tests/transaction_ef_bounded.rs`, the last removed
with the EF stand-in source by #1180 since; below).

### Tests that state the 64-bit width alone

Five tests are compiled only under `cfg(target_pointer_width = "64")`, each a size pin or a
value no 32-bit `usize` holds: `tests/abort_kind_604.rs:117` and `tests/wallet_fault_wire_439.rs:91`
(`size_of::<Error>() == 56`), `tests/transaction_work_budget_378.rs:19` and
`tests/transaction_work_budget_519.rs:439` (`NotJudgedCause` 24 bytes, `Error` 56),
`tests/transaction_size_helpers_1067.rs:145,155` (lengths of 2^53). They are skipped on 32
bits by their own attribute and need no exclusion. `tests/txid_typed_holders_843.rs` pins
`Error`'s size per width instead (56 bytes on 64 bits, 36 on 32).

## Row 6 (b): the run

**The target chosen: `i686-unknown-linux-gnu`.** A hosted x86_64 Linux runner executes its
binaries directly, on the stable toolchain, with the distribution's 32-bit C library and
linker (`gcc-multilib`); the whole unit and integration suite runs there unchanged (threads,
files, `tokio`, `wiremock`). `wasm32-unknown-unknown` has no test harness for this suite (no
threads, no file system, no process arguments), and the wasm runners need the tests rewritten
under another attribute. The features are `full` without `http`: the modules a wasm32 consumer
can take (`http` does not build for wasm32, #152, and it would ask the runner for a 32-bit
TLS library; `wasm` selects host bindings that exist on wasm32 alone). The doc tests are not
run there: they pin public examples, the same on every width.

The job is `tests-32-bit` in `features.yml`: it runs on a dispatch and when a tag's run calls
that workflow. It is no required check and `ci.yml` does not name it
(`tests/arch_ci_32_bit_96.rs`); it joins the required set only after it has been green on `beta`.

**To prove it after the push** (no hosted job can be run from the host the change was made on):

```sh
gh workflow run features.yml --ref <this branch>
gh run list --workflow features.yml --branch <this branch> --limit 1
gh run view <run id> --log-failed   # the `tests (32-bit)` job
```

**What ran on the host (an arm64 Mac; no container, no virtual machine):**

- every unit and integration test natively under `--features full` (the job's feature set, which
  no other job runs): 1,964 unit and 4,275 integration tests passed, 0 failed;
- `cargo build --lib --tests --target i686-unknown-linux-gnu --features full`: all 525 targets
  compile through code generation for the 32-bit target and stop at the link alone (no 32-bit
  linker on the host);
- under the Miri interpreter on `i686-unknown-linux-gnu` (a nightly tool, used on the host as
  a witness only; the job needs none): 86 unit tests passed, and of ten integration files
  chosen for values past 32 bits,
  as far as a time bound a file reached: 61 tests passed and 2 failed (the findings below).
  The interpreter is far too slow for the suite (signatures); the hosted job is the run.

### Findings of the 32-bit run

The job's dispatch on this branch (`gh workflow run features.yml`, run 46759170159) failed
20 tests. None is a wrong answer of the code it judged; by kind:

| Kind | Tests | Mend |
|---|---|---|
| a test that states a 64-bit size or count | 12 | the expectation stated per width |
| the runner | 6 | one 1 GiB set-up thread at a time on 32 bits |
| words by width | 2 | the job's exclusion table, by name |

**A test that states a 64-bit size or count (12).** A byte budget metered in the target's
own struct sizes (the class above) admits more on 32 bits, where every pointer is 4 bytes,
so a count tuned to cross it on a 64-bit host does not cross it there. Each test now states
its expectation through the same `size_of` the budget itself uses, so it asserts the
budget's own arithmetic on every width and skips nothing:

- `tests/beef_link_bound.rs` `the_default_headroom_is_stated_per_output_size`: the
  plain-payment onset by the meter's arithmetic (`modeled_onset`), asserted beside the
  measured one; 616 and 616 where pointers are 64 bits wide, 702 (the wire bound) and 772
  (the heap bound at 32 MiB of wire) where they are 32;
- `tests/beef_link_heap_749c.rs` and `tests/beef_signing_bound_749c.rs`: the sweep a tenth
  past the narrowest the heap bound refuses (738 on 64 bits; 979 and 977 on 32), the wire
  charge asserted under its bound and the refusal the heap bound's;
- `tests/script_chunk_decode_bounds.rs` (three), `tests/script_chunk_decode_resource_class.rs`
  and `tests/script_chunk_spend_budget.rs`: the opcode counts from `32_000_000 /
  size_of::<ScriptChunk>()` (1,000,000 chunks on 64 bits, 2,000,000 on 32);
- `tests/transaction_ef_bounded.rs`: the lowest index past the stand-in source's figure,
  `16 MiB / size_of::<TransactionOutput>()` (the file removed with the stand-in source by
  #1180 since);
- `tests/txid_typed_holders_843.rs`: `Error`'s size, 56 bytes on 64 bits and 36 on 32;
- two unit tests whose expectation held only for a 64-bit `usize`, each stated per width.

The 32-bit figures above are the arithmetic at the 32-bit sizes, read from the compiler for
`i686-unknown-linux-gnu` on the host (an array-length probe: `Error` 36, `ScriptChunk` 16,
`TransactionOutput` 64, `TransactionInput` 104, `Transaction` 152, `MerklePathLeaf` 44;
56, 32, 120, 168, 248 and 48 on the arm64 host; `TransactionInput` as it was before #1180,
which gives it a held spent output).

**The runner (6).** `tests/beef_deep_chain.rs` runs each set-up and tear-down on a thread
with a 1 GiB stack, reserved and not touched. A 32-bit process has a few GiB of address
space, and the harness runs the file's tests on several threads, so several reservations
at once left no room for another thread's stack and the spawn failed with `WouldBlock`
before any of the crate's code ran. On a target whose pointers are narrower than 64 bits
the set-ups now take one lock, so one such thread lives at a time; on a 64-bit target they
run side by side as before.

**Words by width (2).** Both refuse on every width; the WORDS differ on 32 bits. A value
past 2^32 - 1 is read through a `usize` reader, which refuses it as unrepresentable, before
the check that names the field's own bound. A change of either is a change of an error
text and is not made here; the words wait for a later change that unifies them.

1. `Certificate::from_binary`, a field's value length (and its name length and the field count,
   the same reader, `src/auth/certificates/certificate.rs:638,645,656,732`): past 2^32 - 1 the
   refusal is `ReaderUnderflow { needed: 4294967295, .. }` where a 64-bit target answers
   `Certificate field a exceeds the maximum of 1048576 bytes`. Tests:
   `a_certificate_value_length_of_usize_max_is_refused` (`tests/auth_reader_bounds.rs`) and
   `a_declared_field_value_length_over_one_mib_is_refused_before_its_bytes_are_read_275`
   (`tests/auth_certificate_field_bound_275.rs`).
2. The wallet wire processor's getHeaderForHeight height (`src/wallet/wire/validation.rs:227`,
   through `read_var_int_num_strict`, `mod.rs:215`; the same reader at `mod.rs:318,348,361,368`):
   past 2^32 - 1 the frame's words are `Wallet Wire count exceeds the platform` where a 64-bit
   target answers `Invalid getHeaderForHeight height: expected an integer from 1 to 4294967295,
   received 4294967296`. Tests: `a_header_height_above_u32_max_is_refused_not_truncated`
   (`tests/wire_u32_field_bounds_tests.rs`) and
   `a_header_height_outside_1_to_u32_max_is_refused_in_the_reference_words`
   (`tests/wire_processor_validation.rs`).

The older test of each pair was the job's exclusion before the dispatch; the other is its
sibling the dispatch found. The four are the job's exclusions, by name, each with this
reason, and no other test is excluded. The acceptance of a height of `u32::MAX`, which the
older test of finding 2 also asserted, is a test of its own,
`a_header_height_of_u32_max_reaches_the_wallet`, run on both widths. One mend closes both
findings: read the value as a `u64`, judge the named bound, then narrow.

The job's dispatch after these mends (run 46777839021, on b6a9a731, 2026-12-02) is green: 540
test binaries, 6,321 tests passed, 0 failed, 40 ignored, 4 filtered out (the four exclusions).

### What ran on the host for the mends

An arm64 Mac, no container and no virtual machine, so no 32-bit binary runs natively:

- every mended test natively, on a 64-bit target, where each states the same figure it did;
- under the Miri interpreter for `i686-unknown-linux-gnu` (a nightly tool, a witness on the
  host alone; the job needs none), the mended tests whose work the interpreter can finish:
  `tests/txid_typed_holders_843.rs` (6 of 6, `Error` 36 bytes), the BUMP height unit test
  and its five siblings (6 of 6), `a_header_height_of_u32_max_reaches_the_wallet`, and
  `tests/arch_ci_32_bit_96.rs` but its source scan (7 of 7, `this_binary_runs_with_a_32_bit_usize_96`
  among them) pass; the two words-by-width tests of finding 2 fail there in exactly the words
  above (`Wallet Wire count exceeds the platform`), the reason of their exclusion;
- the others (a sweep of hundreds of clones, millions of chunks, a chain of 100,000
  transactions) are past what the interpreter finishes in ten minutes; for them the 32-bit
  figure is the arithmetic above at the probed 32-bit sizes.

## The gate

Recorded in the pull request's body.

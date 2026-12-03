# A heap-profile test counted its neighbours' allocations under `cargo test`'s threads

From `beta` at `83b68c4e`. Tests and their records alone: no line under `src/` and no workflow moves. On `beta` alone: the stable line takes emergency fixes only.

## What was seen

`a_locking_decline_holds_no_chunk_list_of_the_unlocking_script` (`tests/script_chunk_materialisation_budget.rs`) failed twice on 2026-12-03 under `cargo test`: once in the unmutated baseline of one invocation of the complete mutation run (`nightly.yml` run 47105249331, job `Mutants (script, 1/24)`: "a declined spend holds 8200845 bytes live where its two scripts hold 6294304"), so that invocation's eleven mutants of `src/script/script.rs` went untested, and once in a combined local run. The required test job runs each test in a process of its own and never saw it.

## The cause, counted

A `dhat` profiler counts the heap of the whole process, and `cargo test` runs a binary's tests as threads of one process. The binary's guard was taken inside its two measuring helpers alone, so a neighbour's setup ran outside it.

The base (`83b68c4e`), an 18-core macOS host, `cargo test --features "full,http" --test script_chunk_materialisation_budget`, the binary whole unless said:

| Run | Failures | The failing test and its figure |
|---|---|---|
| default threads, 40 runs | 0 | |
| `--test-threads=2`, 40 runs | 32 | `a_locking_decline_...`, 10,396,388 bytes where the scripts hold 6,294,304 |
| `--test-threads=3`, 40 runs | 2 | the same test, 10,394,825 (a later 40: 3, two at 10,394,825 and one at 12,394,825) |
| `--test-threads=1`, 40 runs | 0 | |
| the test alone (`--exact`), 40 runs | 0 | |
| the binary run directly, `--test-threads=2`, 200 runs | 188 | the same test, 10,396,389 |
| the binary run directly, default threads, 400 runs | 0 | |

No other test failed in any run. The excess is 4,102,084 bytes with two threads and 4,100,521 with three (a later run of 40 on the base gave 3 failures with three threads, two at 10,394,825 and one at 12,394,825, both neighbours' scripts counted, and 36 of 40 with two): the 4,000,000-byte script `a_pushdrop_decode_of_a_many_opcode_script_declines_before_materialising_its_chunks` builds before it asks for the guard, and about 100,000 bytes this record does not attribute. The nightly's excess, 1,906,541, is within 100,000 bytes of the 2,000,000-byte script `a_budgeted_spend_of_a_many_opcode_locking_script_declines_before_materialising_its_chunks` builds the same way. A chunk list of the unlocking script kept by the declined spend, the defect the test exists to catch, would be 3,200,000 bytes over in every run, alone and with one thread too: no run shows it. The crate is not at fault.

With two threads the order is fixed: the harness starts the tests by name, the measuring test holds the guard while the test before it ends, and the next one starts its setup inside the measured window. With eighteen threads every setup is over before any test measures, which is why the default run on this host is quiet and a runner of few cores is not.

## The class

Every test file that installs a `#[global_allocator]` (`git grep -l global_allocator -- tests src benches`: thirteen files under `tests/`, none under `src/` or `benches/`):

| Binary | Tests that measure | Tests that only allocate | Exposed to its neighbours under threads |
|---|---|---|---|
| `script_chunk_materialisation_budget` | 4 | 0 | yes: the guard inside the helpers alone (the failure above) |
| `script_budget_before_allocation_348` | 5 | 0 | yes: the guard inside `measure` alone; one test builds a 50,001-byte operand outside it (0 failures of 32 runs with two threads on the base: its bounds are wide) |
| `script_pushdrop_lock_one_allocation` | 1 | 1 | no: both tests took the lock inline as their opening statement (0 failures of 600 direct runs on the base); the change gives the binary the one `serial()` the rule reads, so the scan names its two tests on the base for the form alone |
| `memory_profiling` (behind `dhat-profiling`) | 16 | 0 | yes for one test, `test_749_shared_budget_caps_concurrent_peak`, which built its BEEF of 1 MiB outputs before the guard; three more took it after a `const` or a nested `fn` alone, before any allocation; the other twelve took it as their opening statement |
| `beef_link_form_heap`, `beef_link_form_heap_timing`, `beef_link_heap_budget_749c`, `beef_link_refuse_order`, `beef_link_subject_door`, `script_arithmetic_allocations_378`, `script_arithmetic_result_bound_374`, `script_read_in_place_peak_601`, `transaction_held_output_alloc_1180` | 1 each | 0 | no: one test alone in its binary |

How "run alone" is enforced today for the tests behind the profiling feature: `ci.yml` runs `memory_profiling` and `script_read_in_place_peak_601` in a step of their own under nextest (one test a process) with `RUST_TEST_THREADS=1`, and `affected_tests.py` keeps both out of the whole-suite step (`APART`); under plain `cargo test --all-features` nothing but the binary's own guard keeps its tests apart.

## The mend

Every test of a binary that installs a counting allocator and holds more than one test takes the binary's one poison-tolerant guard (`serial()`) as the opening statement of its body and holds it to the end, the tests that only allocate included. The measuring helpers of the two script binaries take the held guard by reference in place of locking, so neither can be called by a test that does not hold it.

The guard was chosen over one measuring test a binary because it is the form `memory_profiling.rs` already documents, it moves no test to another file (no name, row or selection changes), and it keeps each binary's tests readable side by side. `tests/arch_heap_measuring_tests_take_the_guard.rs` holds the rule over every such binary, so a test added later without the guard is refused; RED on the base with the file overlaid, 1 of 3, naming 15 tests and one file with no `fn serial()`.

No assertion's figure or bound moves; no test is skipped or ignored.

## After

| Binary | Run | Failures |
|---|---|---|
| `script_chunk_materialisation_budget` | default threads, 40 runs | 0 |
| | `--test-threads=2`, 40 runs | 0 |
| | `--test-threads=3`, 40 runs | 0 |
| | run directly, `--test-threads=2`, 200 runs | 0 |
| `script_budget_before_allocation_348` | default threads, 15 runs | 0 |
| `script_pushdrop_lock_one_allocation` | default threads, 15 runs; `--test-threads=2`, 15 runs | 0 |
| `memory_profiling` (`--all-features`) | default threads, 11 runs (a run is 114 s; fewer than the 15 the other binaries ran) | 0 |

Each changed binary also ran once with one test a process (`--exact` for each test) and once under `--test-threads=1`, every test passing.

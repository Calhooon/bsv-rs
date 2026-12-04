# The five survivors left open by the complete run's survivor work (#705)

Made from `beta` at `fddd9216`, which holds the element ceiling of
`reserve_element` (`src/script/spend/limits.rs`). The complete mutation run of
the 0.9.0 release (`nightly.yml` run 46886154726, `mode=complete`, at `beta`
`6d0e5577`, 2026-12-02: 7,067 mutants, 425 survivors after both stages) was
answered in eleven changes on `beta`, which left five survivors open. Each is
read again here at the code on this base; none of the four files moved since
the run, so each stands at the line and column the run names (checked with
`cargo mutants --list --file <file> --features full`). Tests and records: no
Rust source under `src/` changes outside a `#[cfg(test)]` module (one document
under `src/` does: two rows of `src/script/CLAUDE.md`).

## The five

| Mutant | Record | Now | By |
|---|---|---|---|
| `src/script/spend/bitwise.rs:91:38`, `+` to `*` in `Spend::op_shift` | `surv-1202-04.md` | killed | `a_shift_the_allocator_refuses_holds_the_value_and_the_count_705` (`src/script/spend/limits_tests.rs`, the ordinary suite) |
| `src/script/spend/mod.rs:708:28`, `>` to `==` in `Spend::step` | `surv-1202-06.md` | killed, by hand | `a_push_of_exactly_the_element_bound_in_a_branch_not_taken_is_valid_705` (`src/script/spend/limits_tests.rs`, `#[ignore]`d) |
| `src/script/spend/mod.rs:708:28`, `>` to `>=` in `Spend::step` | `surv-1202-06.md` | killed, by hand | the same test |
| `src/script/script.rs:285:32`, `<` to `<=` in `Script::write_bin` | `surv-1202-09.md` | killed, by hand | `write_bin_of_two_to_the_32_bytes_panics_705` (`tests/script_kill_705.rs`, `#[ignore]`d, 64-bit targets alone) |
| `src/script/spend/num.rs:143:39`, `+` to `*` in `Spend::push_number` | `surv-1202-06.md` | open | below |

Each kill is RED on a scratch copy of this tree with its mutant applied by
hand and green without it:

- `bitwise.rs:91:38`: the sum is the bytes the step holds off the stacks (the
  value and its count) in the decline of a result the allocator refuses. The
  result is asked through `zeroed_element`, so through `reserve_element`, whose
  request the unit tests model by an element ceiling. Under a ceiling of 5,
  `OP_LSHIFT` and `OP_RSHIFT` of 10 bytes by 2 bits beside a 2-byte element
  are declined with `limit` 13 and `attempted` 23; the mutant answers 12 and
  22.
- `mod.rs:708:28`, both forms: a push of exactly 2^30 bytes (the default
  mode's element bound) inside `OP_0 OP_IF ... OP_ENDIF OP_1` is valid
  uncapped; both mutants refuse it at the step, executed or not, in
  `Data push > 1073741824 bytes (pc=2)`. The branch not taken keeps the
  element off the stack: 3.2 GB resident (the vector given, the script's
  copy), 0.3 s, debug.
- `script.rs:285:32`: `Script::write_bin` of a zeroed slice of exactly 2^32
  bytes panics in its documented words, `Data too large to push`, before it
  reads the slice (3 MB resident: the zeroed pages are never touched); the
  mutant copies and pushes it (`test did not panic as expected`, 8.6 GB
  resident, 8 s). No 32-bit target holds such a slice, so the test is built
  for 64-bit targets alone.

The three by-hand kills were run on 2026-12-03 on a macOS host of 36 GiB, and
are three entries of `.cargo/mutants.toml` in the form its header defines for a
kill by an ignored test (the nightly's run runs no ignored test).

### Open: `num.rs:143:39`

The figure `value.byte_length() + 1` is read only in the decline of an encoding
the allocator refuses: `ScriptNum::try_to_bytes` (`src/script/script_num.rs`)
asks the allocator through `try_reserve_exact` directly, not through
`reserve_element`, so the element ceiling does not stand there. The largest
encoding a script reaches at that site is about 134 MB (a left shift's result
of 2^30 bits; an `OP_MUL` product of two operands at the read limit is of the
same order), which the host's allocator grants; an allocator that refuses
cannot be installed in a test (`unsafe_code = "forbid"`), and
`try_reserve_exact` refuses for capacity alone past `isize::MAX` bytes, which no
number reaches. Not equivalent: where the allocator refuses, the decline's
`limit` and `attempted` are one byte fewer under the mutant. What would close
it: the encoding's reservation asked through the same modelled request as the
element doors, a change of code outside the tests, not made here.

## The totals of the whole work

Counted on this tree from the seven records under `docs/lanes/` (`surv-1202-01`
to `-06` and `-09`), the bodies of the four changes that carry no record file
(`ea56b992`, `b028a53c`, `a814cb7f`, `4b23fe1c`) and the entries each of the
eleven changes added to `.cargo/mutants.toml`, with this change's moves:

| Group | Change | Survivors | Killed | Equivalent | Open |
|---|---|---:|---:|---:|---:|
| BEEF stream and merkle | `76b4b321`, `surv-1202-01.md` | 40 | 38 | 2 | 0 |
| wallet wire frames, result byte readers, BEEF link meters | `2f4419e5`, `surv-1202-02.md` | 37 | 29 | 8 | 0 |
| interpreter: splice | `fddd9216`, `surv-1202-03.md` | 40 | 33 | 7 | 0 |
| interpreter: pre-Genesis, bitwise, arithmetic | `b627080e`, `surv-1202-04.md` | 40 | 32 | 8 | 0 |
| interpreter: words, lax DER, program, crypto | `3a4f8b73`, `surv-1202-05.md` | 38 | 23 | 15 | 0 |
| interpreter: stack, numbers, dispatch | `22789aab`, `surv-1202-06.md` | 42 | 34 | 7 | 1 |
| identity: looked-up token and record readers | `ea56b992` | 47 | 44 | 3 | 0 |
| HTTP JSON results: action binding and values | `b028a53c` | 39 | 34 | 5 | 0 |
| HTTP JSON tail and script templates | `9af8bde4`, `surv-1202-09.md` | 34 | 33 | 1 | 0 |
| identity: reveal and revoke | `4b23fe1c` | 40 | 33 | 7 | 0 |
| identity: contacts actions and client | `a814cb7f` | 28 | 20 | 8 | 0 |
| all | | 425 | 353 | 71 | 1 |

Before this change: 349 killed, 71 equivalent, 5 open. The splice group's
kill of `reserve_element`'s own mutant is a mutant the run did not hold and is
not counted. Of the 77 entries the twelve changes add to `.cargo/mutants.toml`
for the run, 71 are equivalents and 6 are kills by an ignored test (three of
the splice group, three here); `mutants_entries.py` reads 108 entries in all,
each one listed mutant.

## Corrected by the measuring run (2026-12-03)

The counts above stand: 71 mutants are stated equivalent. What did not hold is
what three of those statements were taken to do. The change `a814cb7f`
(identity: contacts actions and client) stated `src/identity/client.rs:404:21`,
`405:21` and `406:21` (a field deleted from `get_identity_key`'s request)
equivalent and counted the file at 100 percent (80 of 80) from the entries
alone; no run was made, and an equivalent has no RED to show. The measuring
run (`nightly.yml` run 47105249331 at `beta` `83b68c4e`) ran the three all the
same and counted them as the file's survivors (80 of 83, 96.39 percent):
cargo-mutants 27.1.0 does not apply `exclude_re` to a field deletion. They are
the only three entries of that kind among the 108. The run now applies the
entries to that kind itself; the record is `docs/lanes/surv-1203.md`.

## What was not done

No mutation run: each mutant was applied by hand, one at a time. The push
test was also run under the run's features (`full,http,a8-read-in-place,internal-test-doors`),
green without its `>=` mutant and RED with it, the in-place program giving the
step the same push.

On `beta` alone: the stable line takes emergency fixes only.

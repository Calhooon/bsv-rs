# #601: an interpreter that reads a script in place (the design)

Written from `origin/beta` (#1129 landed) when pull request #1151 was open and
editing the same files; #1151 (the script-to-chunks materialisation charged to
the memory budget) and #1080's corpus re-pin have since landed, and this document
is re-read against `beta`'s tip `49e2e4d1`, row by row, below. Step 1 (the walker
and its equivalence property) and step 2 (the `into_source_bytes` selector
primitive) are built, and so are step 3 (the flag and the selector) and step 6 (the
chunk parse rebuilt on the cursor); their build-plan rows are marked so. It is the design
followed step by step behind a flag, the agreement of a spike
that ran the design's core against the current path, and the bar the build must
clear before the flag is turned on, on measured numbers. The build rebased on the
landed shapes and re-read row 23 against #1151 as landed.

## The goal, in one paragraph

A `Script` is parsed into one `ScriptChunk` for each instruction before `Spend`
runs it, and the verify path holds a per-instruction chunk list rather than walking
the bytes in place (`materialise_chunks`, built at `src/script/spend/mod.rs:443`). The node builds
no such list: its interpreter walks the script's bytes with a cursor, one `GetOp`
per instruction (bitcoin-sv v1.2.3 `6504a3aff`, `src/script/script.h:140-198`
`GetOp`/`GetOp2`, `src/script/interpreter.cpp:405-450` `EvalScript`'s `pc`,
`pbegincodehash`, `while (pc < pend)`, `GetOp` at `:450`; the scriptCode
`CScript scriptCode {pbegincodehash, pend}` at `:1473` and `:1569`). The goal:
**on the verify path, the heap is the scripts' own bytes plus the stacks, on every
host, and nothing a caller reads changes.** No default refuses a valid script for the
chunk list's overhead; the overhead is removed instead. This design moves no verdict,
no error word and no wire format.

The sibling's Lean model already reads in place (`bsv-script-lean@387dab35`
`lean/BsvScript/Machine.lean:29` `getOpTail`, the state's `codeSep` a byte suffix),
so the build moves this crate's evaluator toward the model its column is judged by.

## Two candidates rejected, a timing objection, and the answer to each

The issue recorded two candidate approaches rejected, with the objection to each,
and beside them an objection of timing. This design answers each.

The issue's record also decided, on three design reads, a third design: cut the
named allocations inside today's owned types, the interpreter keeping its cached
chunks (the scriptCode written once from them, the error built only where it is
returned). This design departs from that decision for the interpreter: it removes
the chunk list from the verify path instead of trimming its copies, since a cached
list still holds one chunk per instruction. While the flag is off the departure moves
no public shape, wire byte or verdict; the flip's one verdict consequence (open
question 1) is decided by independent design reads (root rule 13) before the flag
is turned on.

1. **An arena breaks the budget's bound on real memory** (a doubling buffer briefly
   holds more than the live bytes it ends with). *Answered: no arena.* The cursor
   allocates nothing. The stack elements stay the owned `Vec<u8>`s they are today,
   charged by the same code at the same moment (`limits.rs`, `stack.rs`). The only
   storage the design adds is a shared handle (`Arc<Vec<u8>>`) to bytes the script
   already holds, moved, never copied.
2. **An allocation-free parse cannot borrow as sketched** (an `io::Read` source;
   the public `Element` and hex fields). *Answered for the interpreter.* That
   objection concerned the BEEF readers, whose input arrives through a reader. A
   script on the verify path is whole in memory before `Spend` is built
   (`judge_input`, `src/transaction/spending.rs:689-690`, builds both scripts with
   `from_binary` from the transaction's bytes). `Spend` owns its scripts
   (`SpendParams` takes them by value), so it moves the bytes out and borrows from
   its own handle: no lifetime reaches a public type. The readers' half of the
   objection still stands and is outside this design.
3. **A change of WHEN a decline happens.** *Answered, with one exception named.*
   The work charge (one unit per instruction reached, skipped branches included), the
   stack charges, the allocator declines and the pre-Genesis counts happen at the
   same instruction with the same figures, because the cursor yields the same
   instruction sequence (rows 21 to 23, 28 and 33 of the table). The one decline whose
   timing cannot survive the flag being turned on is #1151's chunk-header decline
   (row 23): its cause, the chunk list, is gone. Behind the flag the build keeps it
   identical by a count walk (no allocation); dropping it is open question 1.

The residual risks recorded with those objections carried over: the flag silently
off in a harness run, judged per entry against the current tree's flag-off column,
the scriptCode corner cases, the error snapshot's state, the census's noise. The
proof plan answers each (section 4), and the stepwise differential's marker answers
the "flag silently off" risk.

## 1. The table of uses

Every place that reads `chunks` or a `ScriptChunk`: on the verify path
(rows 1 to 29 and 33) and beside it (rows 30 to 32, which stay on the chunk path),
with the file and line of each as `beta` has them at its tip `49e2e4d1`. Since the
doc's earlier tip `7bcd30c1`, #1151 has landed, which moved `src/script/script.rs`
and `src/script/spend/mod.rs`, added `src/script/chunk_budget.rs` (the chunk walk
now lives there, `Script::parse_chunks` delegating to it) and `materialise_chunks`
in `src/script/spend/limits.rs`; the cites below are re-read against `49e2e4d1` row
by row. #843d1 has landed since too: `Script`'s caches are `OnceLock`s in
`src/script/script_cache.rs` and `Script::chunks` lends a slice, which moved
`src/script/script.rs` again. The `spend/` opcode-group files and `src/transaction/spending.rs` are
unchanged from the earlier tip. A bare `:n` is a line of the file named before it
in its row, of `src/script/spend/mod.rs` where the row names none. For each: what
it needs, whether a cursor over the bytes gives it at the same or lower cost,
and what must stay identical. "Identical" always includes the verdict, the error
class and its words, `program_counter` (an instruction index, reported by
`ScriptEvaluationError::program_counter` and inside messages as `pc=`), the work
spent, and the moment of any decline.

| # | Site | Needs | Cursor gives it | Must stay identical |
|---|---|---|---|---|
| 1 | `Spend::from_parts` calls `materialise_chunks` (`spend/limits.rs:198`) at `mod.rs:443`, which builds both chunk lists (`Script::chunks_within`, `script.rs:144-180`, the bounded sibling of `Script::chunks`, `script.rs:356-358`) and records both truncated indexes (`Script::truncated_push`, `script.rs:104-106`, at `limits.rs:235-236`) | nothing per step; a per-instruction chunk list, built before the walk | the scripts' bytes, moved out of a never-parsed `Script` (no copy) | construction never fails where it does not today; #1151's decline (row 23) |
| 2 | `step` switches from the unlocking to the locking script at `program_counter >= unlocking_chunks.len()` (`:563-564`) | the end of the script | byte position `>= len` | the switch at the same instruction: the walk ends exactly when the chunk list does (a cut push is clamped to the end, the folded `OP_RETURN` takes the rest) |
| 3 | `validate`'s loop break at the locking script's end (`:494-495`) | the end | byte position | as row 2 |
| 4 | the instruction fetch `chunks[program_counter]` (`:592-597`) | opcode, the push's bytes | `next_op`: opcode, a data range, the next position; one pass over each byte | the same opcode and data for every instruction (the equivalence property of build step 1) |
| 5 | `program_counter` in every error (`stack.rs:14-27`) and message | the instruction index | an instruction counter kept beside the byte position | the same number at every error |
| 6 | the truncated push (`:599-611`; the index from `Script::truncated_push`, `script.rs:104-106`, over `truncated_push_index`, `script.rs:593-651`) | which instruction is cut short | a bit on the instruction the walk yields, by the same arithmetic (`push_bounds`) | refused when reached, executed or not, same words, same `pc` |
| 7 | the top-level `OP_RETURN` fold (`Script::parse_chunks`, `script.rs:108-129`, delegates to `chunk_budget::parse_chunks_within`, `chunk_budget.rs:87-219`: a lexical IF depth with no floor, `OP_RETURN` at depth 0 takes the rest as data; the fold at `chunk_budget.rs:104-118`; #634) | the lexical depth, the rest's range | the walker carries the lexical depth; the folded instruction's data is the rest's range | the instruction count, the data length every check below sees |
| 8 | the push size check `data.len() > MAX_SCRIPT_ELEMENT_SIZE` before execution, executed or not, the folded `OP_RETURN`'s rest included (`:615-621`) | the data length | the range's length | the same refusal at the same `pc` |
| 9 | the minimal-push rule `is_chunk_minimal_push` (`push.rs:28-60`, called at `mod.rs:639`) | opcode and data | the same rule over `(op, Option<&[u8]>)` | `OP_0` carries no data (true), every other case byte for byte |
| 10 | an executed push copies `chunk.data` to the stack (`:645-646`) | the data | a slice of the held bytes | one element allocation, charged as today |
| 11 | `execute_opcode` takes the chunk (`mod.rs:663`) for its push arms (`:649`, `op_push_data(chunk)`, `push.rs:79-87`) | the data | the slice | as row 10 |
| 12 | `OP_IF`/`OP_NOTIF`/`OP_ELSE`/`OP_ENDIF` nesting, skipped branches (`flow.rs:72-98`, `:140-165`, `if_stack`, `else_stack`; the executing test at `mod.rs:625`, the dispatch of a skipped conditional at `:647`) | the runtime conditional state | unchanged; skipped instructions are still fetched one by one | each skipped instruction still charged one unit of work |
| 13 | `OP_VERIF`/`OP_VERNOTIF`: counted by the lexical depth, a runtime push only with the Chronicle opcodes (`flow.rs:106-138`) | both | the walker counts them as `parse_chunks` does | the fold's position (row 7) |
| 14 | an executed `OP_RETURN` at the top level sets `program_counter` to the chunk count (`flow.rs:179-199`) | the number of instructions after it | the position set to the end; the counter advanced by a count walk of the rest (`count_from`, no allocation, at most once per script) | the `pc` of every later error (the clean-stack and truthy refusals) |
| 15 | an `OP_RETURN` inside a conditional (`returning = true`, `flow.rs:195-197`, the walk continues) | nothing new | unchanged | the parse of every later instruction |
| 16 | `OP_CODESEPARATOR` records `last_code_separator = Some(pc)` (`crypto.rs:143-145`) | where the scriptCode starts | also the byte position after it | the scriptCode's bytes (row 17) |
| 17 | `script_code` (`script_code.rs:34-59`): the offset is `compute_serialized_length(chunks[..start])` over the held chunks (`:43-44`), the bytes `to_binary()` (`:45`, `:51`); the locking script appended inside the unlocking script under `CHRONICLE` and in the default mode; `FindAndDelete` of each non-FORKID signature's push (#654) | a byte offset, the bytes | the recorded byte offset; the held bytes | the same bytes signed for every signature check (the stepwise differential compares these bytes over valid signatures, section 4 item 2) |
| 18 | a FORKID signature's push stays in the scriptCode (`script_code.rs:53-57`, 0.3.27) | nothing new | unchanged | unchanged |
| 19 | the scriptCode becomes a `Script` (`Script::from_binary(&code)`, `script_code.rs:58`) and the sighash serializes it again (`crypto.rs:409`) | bytes | `script_code` may return the bytes; optional, build step 7 | the digest |
| 20 | the push-only check (`validate`, `mod.rs:485`, over the materialised chunks `chunk.op <= OP_16`, the same answer as `Script::is_push_only`, `script.rs:348-350`) | every opcode `<= OP_16` | `push_only`, a walk over the bytes, no allocation; covered by the equivalence property (section 4 item 1) | the folded `OP_RETURN` (`0x6a`) not push-only, as today |
| 21 | the work budget, one unit per instruction reached (`charge_work(1)`, `:591`) | the instruction sequence | the same sequence | the same charges and the same declining instruction |
| 22 | the stack budgets, the node's count, the allocator declines (`limits.rs`, `stack.rs`, `arithmetic_room.rs`) | nothing from the chunks | untouched | untouched |
| 23 | #1151's chunk-header charge (landed on `beta`): `memory_limit: Some(n)` charges both scripts' chunk headers against a shared budget in `materialise_chunks` (`spend/limits.rs:198`), declined at construction (the `resource_declined` field, `mod.rs:311`) and reported by `validate` (`mod.rs:472-473`) and `step` (`mod.rs:536-537`) through `resource_declined_error` | the instruction count of each script | an incremental count walk (no allocation) that charges the unlocking script then the locking script and stops at the crossing instruction, so `attempted` and `limit` equal `chunks_within`'s crossing-point values | identical behind the flag; open question 1 for after it is turned on |
| 24 | the error snapshot (`stack.rs:14-27`: context, `pc`, both stacks, `if_stack`, the memory figures) | nothing from the chunks | untouched | taken where it is taken today |
| 25 | a step that errs leaves `program_counter` where it was (`:653`, the increment, runs on success alone) | the position committed with the counter | the byte position and the lexical depth committed at the end of a successful step alone | a caller that steps again after an `Err` meets the same instruction, as today |
| 26 | `reset` (`:449-463`) | nothing from the chunks | clears the position, the depth and the scriptCode offset | as today |
| 27 | the pay-to-script-hash step (`p2sh_redeem.rs`: `Redeem::of`, `:62-84`, walks the unlocking script's bytes; the step's `Spend` built from bytes, `:112-115`) | bytes | already bytes; the step's `Spend` takes the bytes path | unchanged (the stepwise differential runs through `judge_input`, so the step is exercised on the Bytes path, section 4 item 2) |
| 28 | the pre-Genesis second judgment (`pre_genesis.rs`: the 10,000-byte script check on bytes, `:256`; its own `Spend` built from bytes, `:261-273`; `pre_genesis_before(opcode, data)` per instruction, `:88-118`, called at `mod.rs:613`; the count restarted at `pc == 0`, `pre_genesis.rs:96-98`) | opcode, data length | the same values from the walk | unchanged (the differential runs under a `ChainTip` below the genesis height, section 4 item 2) |
| 29 | the streaming reader (`src/transaction/beef_stream/spends.rs:175` to `judge_input`, `src/transaction/spending.rs:677-712`, both scripts `from_binary` at `:689-690`), `Transaction::verify`, the one-input door | scripts from bytes | all through `judge_input`, so all on the bytes path | unchanged |
| 30 | `Spend::new` (`mod.rs:318`) and `Spend::with_transaction` (`:354`) given a script built by hand (`from_chunks`, a writer door, or a script an accessor has parsed) | the chunks as held | **not given**: a held chunk list need not be its bytes' parse (#661) | stays on the chunk path, unchanged (reading such a script in place changes its verdict, section 3); the safety pin keeps it there (section 4 item 2, the differential door, and build step 3) |
| 31 | the templates and `PushDrop` on the read side (`decode`, `decode_before`, the four answer-token doors; the classifiers `is_p2pkh` and the rest through `template_push.rs`) | chunks; the classifiers already read bytes | not on the verify path | unchanged, #1151's ceiling kept |
| 32 | `Script::chunks()`, `len()`, `to_asm()`, `is_push_only()` and every mutating door (`script.rs`) | chunks | not on the verify path | built on demand and cached, as today |
| 33 | `step`'s end of the executing script: the chunk count read again (`:582-585`), `Ok(false)` once the counter reaches it (`:587-589`), ahead of the work charge | the end of the script | byte position `>= len`, as rows 2 and 3 | `Ok(false)` at the same call, no work charged for it; a caller that steps by hand reads this answer |

Rows: 33 (30 on the verify path, three beside it).

## 2. The design

### The cursor

One crate-private module, `src/script/cursor.rs`, holding one walker that every
reader of a script's instructions shares (one walker, no second loop that can drift):

```rust
pub(crate) struct Op { pub op: u8, pub data: Option<Range<usize>>, pub next: usize, pub truncated: bool }
pub(crate) fn next_op(bytes: &[u8], pos: usize, depth: &mut i32) -> Option<Op>;
pub(crate) fn count_from(bytes: &[u8], pos: usize, depth: i32) -> usize;
pub(crate) fn push_only(bytes: &[u8]) -> bool;
pub(crate) fn minimal_push(op: u8, data: Option<&[u8]>) -> bool;
```

`next_op` is the node's `GetOp` with this crate's two existing readings kept: the
lexical IF depth with no floor and the top-level `OP_RETURN` taking the rest as its
data (#634), and a cut push read as a shorter push flagged `truncated` (where `GetOp`
returns false and the node fails the script, `script.h:190-193`,
`interpreter.cpp:450-451`, which `Spend` reproduces at the instruction it reaches).
Its arithmetic is `push_bounds`' (`push_end`, `push_overflows`), so a length near
`u32::MAX` cannot wrap a 32-bit `usize`. `count_from` and `push_only` are the same
walk with no body, so the equivalence property (section 4 item 1) covers all three
against the chunk parse. `count_from`'s only Bytes-path purpose is advancing the
instruction counter past a top-level `OP_RETURN` so a later error's `pc` is identical
(row 14); it is scoped to that one site and has its own named differential case.

`find_and_delete` keeps its own byte walk (`script_code.rs`); it is byte-based and
unchanged by this design. The build either reuses the cursor there or states in
`cursor.rs` why a second walk is kept, and the equivalence property binds whichever
walk `script_code` uses.

### The interpreter's loop

`Spend` holds, per script, a private

```rust
enum Program { Bytes(Arc<Vec<u8>>), Chunks { chunks: Arc<[ScriptChunk]>, truncated: Option<usize> } }
```

and beside `program_counter` a byte position, the lexical depth, and the byte
offset after the last executed `OP_CODESEPARATOR`. `step` fetches the instruction
from the program (the cursor for `Bytes`, the index for `Chunks`), runs every check
of the table on `(op, data)` in today's order, and commits the counter, the position
and the depth together at the end of a successful step (row 25).

**The selector.** A script takes the `Bytes` program when its bytes are its source:
built from bytes (`from_binary`, `from_hex`) and never parsed, which is exactly the
state where its chunks would be the parse of those bytes (`!parsed && raw_bytes_cache.is_some()`,
a one-line check on `Script` state). A crate-private
`Script::into_source_bytes(self) -> Result<Vec<u8>, Script>` moves the bytes out of
such a script (no copy) and hands any other script back for the `Chunks` program.
Every verify door builds its scripts from bytes (row 29), so the verify path is the
`Bytes` path; a caller of `Spend::new` with a hand-built script keeps today's
behaviour (row 30). Behind the flag the selector also answers `Chunks` unless the
flag is on, and a crate door under the existing `internal-test-doors` feature forces
either program for the differential (section 4); that force door is built under
`cfg(any(test, feature = "internal-test-doors"))` alone, as the crate's other test
doors are (`tests/arch_test_doors_869.rs`), is no part of the API, and is named in
that feature's line of the root `CLAUDE.md`.

**Ordering.** `from_parts` today calls `materialise_chunks` at `mod.rs:443`, which
parses both scripts (filling each script's chunk cache, `script_cache.rs`). On the `Bytes` path `into_source_bytes` must be attempted before
anything parses the script, or every verify script falls to the `Chunks` path and the
flag is a silent no-op. The build step states the ordering, and the marker
(section 4 items 2 and 6) proves the `Bytes` program ran.

`Script`'s layout does not change. The spike tried holding the bytes as
`Arc<[u8]>` inside `Script`: it moved `size_of::<TransactionOutput>()` and with it
the BEEF link-heap weigher's onsets (`src/transaction/beef/link_weight.rs:83` charges
per-output struct size), a decline boundary a caller reads, and
`tests/beef_link_bound.rs`'s onset test failed. Moving the `Vec<u8>` out of the owned
script keeps every layout as it is.

### The public surface

No public type, field, signature or answer changes. `Script::chunks()` and every
public accessor and mutating door keep their answers, built on demand and cached as
today, never on the verify path. `Spend`, `SpendParams`, `TxSpendParams` and
`ScriptEvaluationError` keep their shapes. The private `Spend` fields
`locking_script` and `unlocking_script` are replaced by the two programs; two
in-crate unit-test helpers read them (`params_of` in `spend/chronicle_tests.rs` and
`spend/flag_tests.rs`, and `chronicle_tests.rs:354`) and move to the programs'
bytes in the same step (the spike did so; the library tests then pass).

### The memory model

On the `Bytes` path the heap a `Spend` holds is each script's own bytes once (moved
from the `Script` the caller handed over), both stacks (charged and bounded exactly
as today), the conditional stacks (one byte per open conditional), and for the
duration of one signature check its scriptCode (at most the two scripts' bytes, plus
`FindAndDelete`'s output of the same bound). No figure grows with the number of
instructions beyond the bytes they occupy. `Spend::new` (not the verify path) still
copies the unlocking script once into its own input list (`mod.rs:322`), as today.
Outside the `Spend`, as today, sit the transaction's bytes the scripts are read from
and, for a coin of the pay-to-script-hash shape, the step's copies of both scripts
(`p2sh_redeem.rs:71-74`).

### What #1151's charge becomes

On the verify path the charge has nothing left to count: no chunk is built. Behind
the flag the build keeps its answer identical by an incremental count walk that
stops at the same crossing instruction (row 23), so the differential holds without an
exception. At the accessors, the decoders and on the `Chunks` path (a hand-built
script) the charge stays exactly as #1151 lands it, since chunks are still built
there.

## 3. Measurements (a spike, not a landing)

The spike is a scratch branch from the base, never pushed; its patch and harness are
kept outside the repository and not landed; the build reproduces this section's
agreement from the runs it lists. It replaces the chunk path with the
cursor for every script (no selector), so it measures the core of the design and not
the selector. Its harness builds the input as the verify path does (both scripts
`from_binary`) and runs `Spend::validate`.

### Agreement on the spike (all on one host, 2026-11-30)

| Run | Result |
|---|---|
| `cargo test --features full --lib script::` | 275 passed, 0 failed |
| `cargo test --features "full,http" --lib` | 1,900 passed, 0 failed |
| `script_*`, `conformance_*`, `sighash_*`, `pubkey_*`, `p2sh_*`, `verify_input*`, `fixtures_replay` with `BSV_CONFORMANCE_DIR` and `BSV_NODE_DIR` set | 67 binaries, 460 passed, 0 failed |
| the conformance census (`conformance_scripts`) | total 5,116, run 4,121, passed 4,110, unsupported 958, skipped 37, known failures 11, failures 0: the totals pinned at the base (`beta` has since re-pinned the total to 5,122 with #1080; the build holds those) |
| the node's fixtures (`conformance_node_words_1059`) | the four eras' pinned counts (block post-Genesis 89 agree, 2 attributed; standard post-Genesis 72, 19; block post-Chronicle 116, 17; standard post-Chronicle 92, 41; 0 unattributed) |
| `transaction_*`, `beef_*` | 63 binaries, 769 passed, 0 failed |
| a differential of answers: every input of `fuzz/corpus/fuzz_script_spend` and `fuzz_script_spend_default` (1,362) under ten modes (the default mode at versions 1 and 2; the block and standard words of both eras at versions 1 and 2); one line per answer (verdict, words, context, `pc`, the resource limit, the work spent, a SHA-256 of the whole error's `Debug` with its stacks) | 13,620 lines, 0 differ between the base and the spike |
| the same over one hand-built script, `OP_0` holding one byte (written `00 07`) | differs in all ten modes: valid on the chunk path; on the bytes, `A push declares more bytes than the script holds; the script cannot be parsed past it (pc=1).` This is why row 30 keeps the chunk path |

The agreement above is a final-answer differential (one line per input), not per step,
and over inputs the fuzz corpora can build (no valid signatures, no `ChainTip`).
Section 4 item 2 raises it to the per-step gate the flip is judged on.

### What the design holds

On the `Bytes` path the measured peak for each shape is the script's own bytes, the
stacks' bytes and a small constant, and no figure grows with the number of
instructions. The move of the bytes out of the owned script (rather than a clone) is
what makes "the script's bytes once" true. The heap figures are recorded with the
build's pins as dhat tests (proof plan item 8). No time change is claimed for the
small shapes; the build measures time on a dedicated benchmark host with the flag's
pins, since that host measures a pushed commit and the spike was never pushed.

## 4. Proof plan: the bar before the flag is turned on

The current path stays the oracle behind the flag until the decision to turn it on,
and the build is judged on these, each run with the flag on and off:

1. **The walker's equivalence**, a property test over `next_op`, `count_from` and
   `push_only` (one walker, no second loop that can drift): for every byte string
   (the vectors, the corpora, generated bytes up to a few KB with every push form at
   every truncation offset, each length-prefix byte and each data byte, and every
   depth edge, `OP_RETURN` at depth zero positive and negative, a stray `OP_ENDIF`),
   `next_op`'s instruction sequence equals `parse_chunks(bytes, true)` mapped to
   `(op, data)`, the instruction count equals `count_from` (the count-walk charge
   depends on it), `push_only` agrees, and the `truncated` bit sits on the instruction
   `truncated_push_index` names. A named case asserts `count_from` at the one
   top-level `OP_RETURN` pc site.
2. **A stepwise differential** and the gate (not the spike's final-answer
   differential), under `tests/` and as a fuzz target (`fuzz_script_read_in_place`):
   the same input through both programs in one process (the `internal-test-doors`
   door), compared after every `step` (the verdict, the error's words, class, context,
   `pc`, both stacks, `if_stack`, the memory figures, `resource_limit`, the work
   spent), AND the transient scriptCode bytes a signature check signs, over inputs
   that carry valid signatures, for each code-separator, unlocking-append and
   `FindAndDelete` family, each case RED on a deliberately wrong `code_sep_pos` offset
   (a one-byte offset error that both paths would otherwise mask by a failing check).
   The differential runs through `judge_input` so the pay-to-script-hash step (row 27)
   is on the Bytes path, and under a `ChainTip` below the genesis height so the
   pre-Genesis second judgment (row 28) is on the Bytes path, not `Spend::new` alone.
   A marker the Bytes path sets, read by the test, proves the flag's path ran in every
   run (and answers the "flag silently off" risk).
3. **The node's own fixtures**, `tests/conformance_node_words_1059.rs` (in CI since
   2026-11-30), their pinned counts unchanged.
4. **The conformance totals**, `tests/conformance_scripts.rs` and
   `tests/conformance_beef.rs`, unchanged: the totals `beta` pins when the build
   lands (#1080's re-pin to the reference head's corpus has landed since the base).
5. **The sibling's column**: `harness/run --impl bsv-rs --corpus all` from a scratch
   copy pointed at the build's tree, flag on and flag off, every entry's verdict and
   error code equal to the flag-off column of the same tree (never a stored baseline
   and never by counts), as the issue's comment on the sibling's evaluator asks.
6. **The sibling's proof obligations**, which speak of the walk this design
   implements (`bsv-script-lean@387dab35`): `Machine.lean:29` `getOpTail` (the
   instruction read); `Sighash.lean` `findAndDelete` (`:310`), `findAndDelete_nil`
   (`:430`), `scriptCodeWalk_truncated` (`:590`), `getOpTail_codesep` (`:596`),
   `scriptCodeWalk_op` (`:607`), `serScriptCodeOriginal_truncated` (`:614`);
   `Properties/Sighash.lean` `scriptCode_unlock_site` (`:59`), `codeSep_sites`
   (`:81`), `scriptCode_unlock_site_forkid` (`:97`), `codeSep_last` (`:308`),
   `codeSep_run_suffix` (`:365`), `scriptCode_last` (`:393`), `scriptCode_run`
   (`:444`); `Properties/Resources.lean` `loop_opCount` (`:57`), `execStep_opCount`
   (`:216`), `loop_opCount_le` (`:236`). The build names one test of the
   differential for each family: the scriptCode starts at the byte after the last
   executed separator (`codeSep_last`), the unlocking-site append (`scriptCode_unlock_site`
   and its FORKID form), a cut push ends the walk (`scriptCodeWalk_truncated`), one
   count per instruction reached (`loop_opCount`). The Lean reads no fold of a
   top-level `OP_RETURN`; that reading stays this crate's (#634) and is judged by the
   column, not by a theorem.
7. **The mutation run** (`cargo mutants --jobs 1`) over `cursor.rs` and the changed
   lines of `spend/mod.rs`, `flow.rs`, `crypto.rs` and `script_code.rs`: every
   survivor killed or declared equivalent after three independent inspections.
8. **The numbers of the flip**: `script_spend`, `script_bench` and `memory_bench` on
   a dedicated benchmark host, base against the flag, a row read as changed only when a second
   run shows it again; and the three peak-heap shapes as dhat pins
   (`tests/script_read_in_place_peak_601.rs`): on the `Bytes` path a peak at most the
   scripts' bytes, the stacks' bytes and a small constant (the pin's exact bound set
   with the build), each pin RED on the `Chunks` path.

**The merged bar before the flag is turned on:** the stepwise differential green both
ways with the scriptCode-byte comparison over valid signatures, through `judge_input`
and under a pre-Genesis tip, the marker proving the Bytes path ran (item 2); the
walker-equivalence property green (item 1); the selector-safety pin green, every
verify door on the Bytes path and every other script on the Chunks path (item 2 door
and row 30); row 23 proven equal on a large script at a tight `memory_limit` and high
`work`, or the drop recorded (open question 1); the sibling's column, the node
fixtures and the pinned totals unchanged both ways (items 3 to 6); the mutation
survivors killed or declared equivalent (item 7); the flip numbers measured on a
dedicated benchmark host (item 8), the flag its own, off by default, outside `full`.

**What would stop it:** any difference in the stepwise differential other than
#1151's decline after the flag is turned on (and that only if the decision is to
drop it); any moved entry of the sibling's column or any moved pinned total; a panic
on any input; a peak not reduced on the many-opcode shape; a time regression on the
seed corpus confirmed twice on a dedicated benchmark host past the 5 percent gate.

## 5. Build plan (one step at a time, each green, the oracle untouched)

Before any step: #1151 on `beta` (it rewrites `parse_chunks`, adds the chunk-header
charge and edits `spend/mod.rs` and `limits.rs`) is landed; #1129 is there already
(the base); #1080's re-pinned totals are on `beta` (item 4 above). The build rebased
on the landed shapes and re-read row 23 against #1151 as landed.

Step 1 is split: the walker and its equivalence property land as their own
purely-additive step; the rewrite of the live `parse_chunks`/`parse_chunks_within`/
`truncated_push_index` onto the cursor is deferred to step 6 (built since: the row
below), so the flag-off verify
path is byte-identical to the base and a parser drift is bisectable. The rule 11
unification is a maintainability goal, not a #601 requirement; the equivalence
property of step 1 is the standing anti-drift binding while the two walks coexist.

| Step | Files | The test RED before it | Size |
|---|---|---|---|
| 1. BUILT. The walker (`cursor.rs`) and its equivalence property, purely additive; nothing live rebuilt on it; behind the `a8-read-in-place` feature (off by default, not in `full`). The cursor's own fuzz target came with this step: `fuzz_script_cursor`, the same property on any bytes through the door `script::cursor_walk_for_test` (built only with `internal-test-doors` beside the flag), its seeds by `fuzz/corpus-gen` and its row in the nightly's matrix | `src/script/cursor.rs` (new), `src/script/cursor_tests.rs` (new), `Cargo.toml`, `src/script/mod.rs`; `fuzz/fuzz_targets/fuzz_script_cursor.rs` (new), `fuzz/Cargo.toml`, `fuzz/corpus-gen`, the nightly's matrix | `src/script/cursor_tests.rs`: the equivalence property over `next_op`, `count_from`, `push_only` (compile-RED: the walker does not exist); each family RED on a fault planted in the reader; `tests/arch_fuzz_targets_dispatched.rs` and `tests/fuzz_corpus_regenerates_802.rs` RED until the matrix and the corpus name the target | about 180 lines, and about 100 for the target |
| 2. BUILT. `Script::into_source_bytes` (crate-private, the selector primitive), behind the `a8-read-in-place` feature: a never-parsed `from_binary`/`from_hex` script yields its own bytes moved out with no copy (`Ok`), any other script handed back whole (`Err`). Its own fuzz target came with this step: `fuzz_script_into_source_bytes`, the same property on any bytes through the door `script::source_bytes_of_binary_for_test` (built only with `internal-test-doors` beside the flag), its seeds by `fuzz/corpus-gen` and its row in the nightly's matrix | `src/script/script.rs`, `src/script/script_cache.rs`, `src/script/into_source_bytes_tests.rs` (new), `src/script/mod.rs`; `fuzz/fuzz_targets/fuzz_script_into_source_bytes.rs` (new), `fuzz/Cargo.toml`, `fuzz/corpus-gen`, the nightly's matrix | `src/script/into_source_bytes_tests.rs`: a `from_binary` script yields its exact source bytes (which, being the bytes given, parse to its chunks); the moved bytes keep the cache's own heap buffer (a pointer-identity check, standing in for the design's parenthetical dhat no-allocation note: it proves the buffer is not copied and runs in the feature-on suite); a parsed or hand-built one handed back unchanged (compile-RED: the method does not exist); each family RED on a fault planted in the reader; `tests/fuzz_corpus_regenerates_802.rs` and the doors list of `tests/arch_test_doors_869.rs` RED until the corpus and the list name the target and its door | about 60 lines, and about 25 for the target |
| 3. BUILT. The flag and the selector: a feature off by default and outside `full`; `Program` in `Spend` (`src/script/spend/program.rs`); the step loop, the push-only walk, the `OP_RETURN` count walk, the scriptCode offset, the error position and the incremental count-walk form of #1151's decline on the `Bytes` path; the `internal-test-doors` differential doors scoped to the test and fuzz feature; the Bytes-path marker. The executing differential (the gate for a step that runs) came with this step: `tests/script_read_in_place_differential_601.rs` over both programs on every script vector and a generated set, the conformance census feature-on, the dhat peak pins (`tests/script_read_in_place_peak_601.rs`), and the fuzz target `fuzz_script_read_in_place` (design step 4, folded in). `execute_opcode` moved to `spend/dispatch.rs` to keep `mod.rs` under the ratchet. `materialise_chunks` became `materialise` over the programs | `Cargo.toml`, `spend/mod.rs`, `flow.rs`, `crypto.rs`, `script_code.rs`, `push.rs`, `limits.rs`, the two test helpers; `CLAUDE.md` (the Features block: the new flag's line; the force door in `internal-test-doors`' line), `README.md` (the features paragraph), `CHANGELOG.md` (the entry under `[Unreleased]`), `tests/CLAUDE.md` (a row for each new test file) | `tests/script_read_in_place_differential_601.rs` (compile-RED: the door does not exist), the selector-safety pin, and the dhat pins (RED on the `Chunks` path) | about 450 lines |
| 4. FOLDED INTO STEP 3. The interpreter's fuzz target and its corpus (the cursor's came with step 1): `fuzz_script_read_in_place`, its 12 seeds by `fuzz/corpus-gen` and its row in the nightly's matrix, built with step 3; the fuzz crate builds the three targets of the flag under its own `a8` feature and every other target without the flag, so the interpreter's targets fuzz the shipped path | `fuzz/fuzz_targets/fuzz_script_read_in_place.rs`, `fuzz/Cargo.toml`, `fuzz/corpus-gen`, the nightly's matrix | `tests/arch_fuzz_targets_dispatched.rs` and `tests/fuzz_corpus_regenerates_802.rs` RED until the matrix and the corpus name it | about 150 lines |
| 5. BUILT. CI: the test suite and the wasm32 slice of rule 6 built with the flag. `features.yml`'s job `tests-a8-read-in-place` (a dispatch and every tag's run) runs the whole unit and integration suite under `full,http,websocket,a8-read-in-place,internal-test-doors` with the conformance corpus and the node's fixtures checked out at `ci.yml`'s commits and asserted present (proof plan items 2 to 4 with the flag on; the same files run with the flag off in `ci.yml`), then builds the combined slice and `full,wasm` for wasm32 with the flag; a pull request runs two commands more in steps it already has, Clippy on `full,a8-read-in-place` (the flag without the test doors) and the combined wasm32 slice with the flag | `.github/workflows/ci.yml`, `features.yml`; `tests/arch_ci_a8_read_in_place_601.rs` (new), `tests/arch_workflow_pinned_sets_1034.rs` | `tests/arch_ci_a8_read_in_place_601.rs` (4 of 6 RED on the workflows of before); the expression pins of `tests/arch_workflow_pinned_sets_1034.rs` RED until they name the job's two paths | about 80 lines of workflow, and about 190 for the test |
| 6. BUILT. The deferred unification: `parse_chunks`/`parse_chunks_within`/`truncated_push_index` rebuilt on the cursor (rule 11), guarded by step 1's equivalence property; flag-off behaviour byte-identical, bisectable. The cursor is compiled in every build since (its declaration under no `cfg`); `count_from` and `push_only` are built only with the flag (or for the unit tests and the test doors). `next_op_unfolded` is the same read with no `OP_RETURN` fold, for `script_asm.rs`'s read of the rest after a fold. `spend/script_code.rs` keeps its own walk for `FindAndDelete` (the node's `GetOp2`, which refuses a cut push and keeps the bytes after a failed read: other rules), stated in `cursor.rs`' header. The default is not changed by this step: the feature stays off and outside `full`. Speed on the shipped path: as the step was built at its opening the parse of a script of many instructions was slower than the hand-written loops (the chunk parse of 10,000 one-byte opcodes by about a quarter, `truncated_push` over 1,000 direct pushes by about a half, measured on a quiet machine), so the parse writes an opcode's chunk in an arm of its own with the charge and the reservation inside each arm, and the cursor's whole direct push takes its next position as the body plus the declared length, the clamp kept for the cut push alone (`cut_push_end`, cold and inline; the length-prefixed pushes' clamp in `cut_pushdata`, cold too); nine rows of `benches/script_bench.rs` read the parse and the walk over scripts of many instructions since | `script.rs`, `chunk_budget.rs`, `cursor.rs`, `mod.rs`, `push_bounds.rs`, `cursor_tests.rs`; `benches/script_bench.rs` | `tests/script_parse_on_cursor_601.rs`: the walks as they stood before this step kept there as the oracle, the public parse held to them (chunks, the truncated push, every answer and decline under a chunk-header budget) over the script vectors, the conformance corpus, the six script fuzz corpora, every one- and two-byte script, every push form cut at every offset and a seeded generated run (green before and after: the identity), read through the cursor's door too beside the flag; and its guard that neither function decodes a length or counts a conditional itself (RED before), that the parse keeps its arm for an opcode without data and the cursor its two direct-push arms | about 120 lines |
| The default. BUILT on its own pull request, held for the 0.10.0 cut: `select_program` under no `cfg`, so a never-parsed source-bytes script runs the `Bytes` program in every build and a parsed or hand-built one the `Chunks` program, the differential's oracle; `charge_bytes_headers` kept, so no decline moves; the feature kept, turning nothing on beyond `script`; the test doors under `internal-test-doors` alone, so the differential and the peak pin run wherever the doors are built | `src/script/{cursor,script,script_cache,mod}.rs`, `src/script/spend/{mod,program,step,flow,crypto,differential,tests}.rs`, `Cargo.toml`, the two test files' heads | `a_script_given_as_bytes_is_read_in_place_by_default_601` in `src/script/spend/tests.rs` (compile-RED in a default build before it: no `Bytes` variant; RED by value on a planted `select_program` that returns `Chunks`, as is the peak pin) | about 200 lines, most of them `cfg` lines removed |
| 7. Optional: `script_code` returns bytes (rows 17 and 19), behind the same flag | `script_code.rs`, `crypto.rs` | the differential (green), a dhat pin on a script of many signature checks (RED before) | about 60 lines |

Each row says what stood when its step was built. The flag, its job in `features.yml`
with that job's test, its commands in `ci.yml` and the fuzz crate's `a8` feature are
removed since (`docs/MIGRATION-0.10.md`, row 3).

The measurements and the record of the flip fold into the flip commit (`docs/a8/`,
`benches/baseline.json`); the flag is turned on on the measured numbers, not in a
build step. Step 5 turns nothing on: the flag stays off by default and outside `full`,
and the whole with-flag suite is no required check of a pull request (it lengthens a
dispatch of `features.yml` and a tag's run by one job, and a pull request by two
commands that compile this crate alone).

What conflicts: #1151 (same files: land it before step 1); #514 (`a8-scriptnum`,
the script-number type) edits `arithmetic.rs` and `num.rs`, not the step loop, and
shares the differential's harness: land this design's step 3 before #514's
differential so both use one door; the issue's reader rows (BEEF) touch no file of
this design; the issue's rows 32 and 33 (the error's hex rendered when displayed)
touch `stack.rs`'s `error`, beside row 24: whichever lands second rebases.
`docs/design/90-interpreter-speed.md` plans S1 to S3 on the same lines (the chunk
clones of `Spend::from_parts`, the step loop's fetch, the scriptCode built once as
bytes). On the verify path this design replaces its S1 and S2 (no chunk list is built
there, so nothing is cloned or indexed) and takes its S3 as build step 7; its S0, S4
and S5 stand. The build reads which of S1 to S3 have landed before step 3, and a step
of #90 not landed by then is not started on these lines.

## 6. Open questions, each with a recommendation

1. **#1151's chunk-header decline on the `Bytes` path once the flag is on.** The
   chunk list it guards is gone on the Bytes path. Kept identical behind the flag by
   the incremental count walk with `chunks_within`'s crossing-point figures (row 23),
   and proven equal on a large script at a tight `memory_limit` and high `work`.
   Recommendation: drop it on the Bytes path at the flip, a decline becoming a verdict,
   decided by independent design reads (root rule 13) before the flip and stated in
   the changelog entry of the flip, with no migration (no caller is asked to
   do anything, and off-by-default means no caller meets it before the flip). Keep it
   on the `Chunks` path and at the decoders.
2. **A hand-built script whose chunks are its bytes' parse.** Recommendation: leave it
   on the `Chunks` path. Telling such a script apart costs a walk, it is never on the
   verify path, and the measured `00 07` case shows the cost of a wrong guess.
3. **The flag's name, and feature unification.** A Cargo feature is global per build
   graph: if any consumer in a workspace enables it, it is on for all. The issue names
   one flag, `a8-alloc`, for the whole cycle (the readers and the interpreter).
   Recommendation: a flag of its own for this change (`a8-read-in-place`), off by
   default and outside `full`, so it can be turned on, measured and reverted alone,
   with `a8-alloc` kept for the readers' rows; a build that does not enable the flag
   stays on the Chunks path until the flip.
4. **The benchmark host's numbers before the build.** Recommendation: none needed; the
   spike's heap rows are deterministic and are the design's claim, and the time rows
   are the build's to measure on a dedicated benchmark host (proof plan item 8).

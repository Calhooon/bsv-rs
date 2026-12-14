# The speed loop's record

Every change made to this crate for speed is entered here, read A against B
by its counts on hosted runners, and kept or not by the rule below
([#1183](https://github.com/Calhooon/bsv-rs/issues/1183)). The pieces it
points at are older than it: the benches and the comparison tool
([benches/README.md](../benches/README.md), `tools/bench-compare`), the record
of a machine's figures (`benches/baseline.json`), the allocation rows
(`tests/memory_profiling.rs`) and the hosted comparison (`bench.yml`).
`tests/arch_speed_loop_record_1183.rs` holds the table's form.

A gain in speed is claimed by an entry of this table and in no other way. That
is not the only way a recorded figure moves. A machine's entry of
`benches/baseline.json` is recorded again, whole, when the benchmark
inventory or the toolchain changes, or when the tree's dependency graph no
longer fits the lockfile the entry was recorded with
([benches/README.md](../benches/README.md), "Recording and CI" and "The entries
and the quiet local host"). A baseline recording replaces that
machine's figures with one run's, so that a later comparison on that machine
has the current tree to stand against. It is not a claim of speed: a figure
that differs between two recordings is entered here only when a change is
named for it and measured by the rule below. The scoreboard collects each
run's figures in the same sense ([NORTH-STAR.md](NORTH-STAR.md): "An available
baseline is not a measurement of the current PR").

## The rule

**The judge is the counts** ([#1348](https://github.com/Calhooon/bsv-rs/issues/1348)).
A speed change, a function cut on a measured path and a release are each
judged by the counts `speed-stage1.yml` reads on hosted runners, A against B,
and by no timing: a timing waits for a quiet machine, the hosted counts gave
the timing's answer on the cuts read both ways, and a machine that is never
idle must not decide when a change can be read. One dispatch reads them:
`gh workflow run speed-stage1.yml --ref main -f base=<A> -f head=<B> -f rows='<id>; <id>'`
(the ids separated by semicolons, as an id holds spaces and commas; #1345);
the input `benches` (`-f benches='<bench>; <bench>'`, empty for every target)
counts the named bench targets alone, refuses a name that is no target before
any job starts, and the record names the targets it did not run and every
claimed row no counted bench holds (`claimed_not_read`).
Each row runs alone, its routine once, in Criterion's test mode under
`valgrind --tool=callgrind` (the instructions retired inside the routine) and
`valgrind --tool=dhat` (the blocks and bytes allocated inside it), twice under
each tool (a row timed through `iter_batched` or `iter_batched_ref` counts its
setup closure too, which Criterion calls inside the frame the counts are taken
at, and is named so in the record). Every side is built and counted by one
recipe: one toolchain on one runner image with one checkout path, one lockfile
and one script corpus, and the counted process run with one environment written
whole by the script, address-space randomization off and a preloaded library
that answers every entropy call with one fixed stream, so a bench that draws a
key or a hasher's seed in its process draws the same one on every side. Every
side is built with the bench profile's codegen units set to one, for a pull
request's counts and a release's alike (the input `codegen_units`, which takes
another number for both sides, or the word `manifest` for the build as each
commit's manifest sets it; a number asked for is not that build even at the
compiler's default of 16, since the compiler merges its small units only when
no number is given, and an empty value is not that build either, since a
dispatch that sends the input empty is given its default of one unit): one
pair of commits of a refactor that changes no behaviour read
`rows 185 moved 59 faster 0 slower 1 new 0 removed 0` built as the manifest
leaves it (run 48353057313) and
`rows 185 moved 8 faster 0 slower 0 new 0 removed 0` under one unit (run
48353136983), the slower row a loop the change did not name, moved by the
crate's split into units. Every side's bench is linked by one layout too, the
input `link_layout`, by default the system's linker, which acts on the link
alone (`benches/README.md`, which names the runs: under the build's own
layout a side's bench binary is read or not by how that build happens to be
laid out, and under the system's linker every side was read). A is
counted a second time, A', on a runner of its own. The artifact `stage1`
holds `stage1.json`: every row's counts on A, B and A', the rows whose counts
moved and those of them the `rows` input does not claim, the rows whose counts
hold their setup (each also read as moved or not by its counts, as any row),
and, named apart with every reading and never read as moved or same, the rows
whose count a side's own two runs disagree on or A and A' read differently; a
claimed row among those is one the run says it cannot judge. The benches
`numbers_large`, `beef_stream_memory` and `wallet_http` are not read there,
each for the reason the script names.

**Each row's reading.** The script reads a count as moved by any difference,
with no tolerance. The rule reads each row of `stage1.json` whose counts are
exact on the run:

- `SLOWER`: its instructions at B rise over A's by more than 1 percent and by
  more than 50 instructions, or its heap blocks or its heap bytes rise at all;
- `FASTER`: it is not `SLOWER`, and its instructions fall by more than 1
  percent and by more than 50 instructions, or its heap blocks or its heap
  bytes fall;
- `LEVEL`: anything else.

The two bounds on instructions are the rule's own, set here: neither the script
nor a measurement states a noise figure for a count (a count read on two
runners of one recipe repeats, which is why a side is read twice and A again as
A'). A heap count has no bound, since an allocation is never noise.

**Rows one side holds, and rows not exact.** Every row of a run is read by one
of three cases, so that no row holds a change or a release for ever:

- (a) A row that B holds alone is new, and a row that A holds alone is
  removed: neither is compared, neither reads `SLOWER` and neither holds a
  tag. The script names each such row, `NEW <row>` or `REMOVED <row>` in its
  output and under `new` and `removed` in `stage1.json`, never as a refusal (a
  target on one side alone among them, beside its empty cell), so a run whose
  only finding is such rows is green and is read for every other row; a row
  that one read of a side holds and the other does not (A without A', or the
  reverse) is a missing cell, still refused, and a claimed row that is new or
  removed is named `CANNOT COMPARE`. A bench target that B's manifest no longer declares is not counted at all (the plan reads B's manifest), so the script names none of its rows: its rows are the removed list, named by the reader from A's run or A's bench list. A
  release's changelog entry names both lists when they are not empty; a
  change's own text names them the same way.
- (b) A row whose counts are not exact on the run is read once more by the
  run's own repeat, the same dispatch made again. For a change, a row not
  exact on both runs is named in the entry with every reading and is not read
  as level. For a release, a row not exact on both runs is judged for that
  release by the timing record of `bench.yml`'s A/B for that row alone, slower
  only past that record's own bounds in both of its attempts, and the
  release's changelog entry names it as read by the timing (`RELEASING.md`
  step 4). Where that record holds no verdict of the row (a row the
  timing comparison does not measure), the entry names it with every reading.
- (c) Every other row is read by the counts, as above.

**A narrowed run.** A release's run counts every bench target: it is
dispatched with no `benches` input (`RELEASING.md` step 4). A change's screen
may be narrowed to the targets that can reach the change, by the map of
[benches/README.md](../benches/README.md), "Which benches reach which
modules". A narrowed run is never read as level for a row it did not count:
its `stage1.json` names the targets it left out under `not_run`, and a row not
counted has no verdict.

**What a change brings before it is read.**

1. The row or rows it claims to move, by their ids in `stage1.json` (the
   Criterion ids `run.json` uses too: a bench row, a memory row, an allocation
   pin of `tests/memory_profiling.rs`). A change that names no row is not read.
2. A and B: the commit without the change and the commit with it.
3. The counts of A against B, one dispatch of `speed-stage1.yml` above, and
   each row's reading.
4. The memory rows, the allocation pins, if the change allocates differently.
5. The guards, green on B: the node-parity vectors and the conformance corpus
   with every verdict and error text unchanged, a differential against the
   code it replaces, the fuzz targets that reach it, and the mutation pass
   over the changed lines. One dispatch runs every guard but the
   differential on the hosted runners,
   `gh workflow run speed-guards.yml --ref main -f base=<A> -f head=<B> -f rows='<id>; <id>'`
   (#1344; the ids separated by semicolons, as an id holds spaces and
   commas): the conformance corpus and the node's fixtures (the `vectors`
   step of each commit's own `ci.yml`) and the node oracle's harness at each
   commit's own pin, on A and on B; the fuzz targets the diff from A to B
   reaches, ten minutes each on B (the first red target cancels the others); and the nightly's probe of the diff from A
   to B, dispatched and waited for. Its artifact `guards` holds
   `guards.json`, every guard with its verdict (B's; A's outcome beside it),
   and the run is red when a guard is, naming it. The plan reads the fuzz
   targets from B's tree, and a guard run on both commits is red when A's and
   B's pins differ (the corpus and fixture commits `ci.yml` names, its
   `vectors` step, the shared vectors, the conformance census files and
   every test file either commit's `vectors` step runs, the node oracle's
   pin and column), naming them: a speed change moves no pin,
   and a pair that must move one is measured after the pin has landed on its
   own. The probe's guard is green where the probe's run is: its evidence
   complete, every mutant of the diff judged and none left alive by its
   confirmations (a probe of a diff is red on a missed mutant,
   `docs/NIGHTLY.md`); the run is linked from `guards.json` and read before
   the `KEEP`. The differential is the change's own test.

| Verdict | When |
|---|---|
| `KEEP` | The change claims speed; every claimed row reads `FASTER` by its counts; no row of the run reads `SLOWER`; every claimed row's counts are exact on the run; the guards are green. The entry names the pull request that landed it, and the changelog entry of that pull request carries the counts |
| `REVERT` | The change had landed and its counts do not meet `KEEP`. The entry names the pull request that takes it out |
| `DECLINE` | The change had not landed and its counts do not meet `KEEP`, or it is not a speed change (below). What was tried and its counts stay in the table |
| `OPEN` | Entered and not yet decided: not counted, or counted with a claimed row the run cannot judge (its counts not exact), which holds the entry open until a run reads it exact and the entry says how |

There is no appeal to a run chosen after one is read: a count repeats, so a
second dispatch is taken only where the first could not judge a row. A change
that does not win is recorded and dropped that day, and may be entered again as
a new entry when the change itself is different.

**A change that claims no speed.** A function cut, a lint slice or any other
change on a measured path that claims no speed is read by the same counts and
is no entry of the table: it is `LEVEL` when no row of the run reads `SLOWER`
(of a narrowed run, the rows it counted alone).
A row that reads `SLOWER` is mended until it reads level, or its rise is stated
in the change's own text (its pull request's body and its changelog fragment)
with its cause and its counts on A and on B.

**What the counts cannot see.** A count is the work the code asks of a
processor that callgrind emulates, not the time a real one takes. It does not
see a backend the processor picks at run time that callgrind does not emulate
(a hash or an elliptic-curve routine chosen by the processor's features), time
spent in the kernel (a system call, a page fault, a thread's wait), or the
effects of caches, branch prediction and link layout. Nor does it see, under
one codegen unit, a slowdown that the default build's split of the crate into
several units brings (a call no longer inlined across two units): the build a
user gets, when the profile names no number, is not the build counted, so a row
can be slower there and level here; a dispatch with `-f codegen_units=manifest`
counts the build the manifest sets. A change whose claim
rests on such an effect brings a timing as its evidence, taken where it can be
taken (below); that timing is the change's statement, written in its entry's
figures beside its counts, and never a gate.

**A timing, when one is taken.** A timing on the quiet host is a confirmation,
never a gate: no step of the loop, no landing and no release waits for one.
When one is taken it is taken so:

- (a) The quiet host (the `macos-aarch64 / Apple M1 / 8 cores` entry of
  [benches/README.md](../benches/README.md), which runs nothing else) and its
  one-minute load read before each run. A run starts only under a load of 2
  with no other build running. A timing taken at load is not a timing and
  enters no cell of the table.
- (b) Two attempts, interleaved, each side in three layouts: A then B, then B
  then A, each side by `tools/layouts/measure.py --layouts 3` on its tree
  (three `tools/bench-compare --measure --layout <k>` runs, one a layout,
  one after another), and `tools/bench-compare --layouts 3 --ab` over the
  six pairs, one lockfile and one corpus for all four sides. A layout is the
  tree as cargo builds it (layout 0), or the same objects relinked in the
  order `tools/layouts/mkorder.py` draws from seed 1 or seed 2 (its recipe in
  [benches/README.md](../benches/README.md), "Layouts"), and a side's median
  for a row is the least of its three. The claimed rows may be
  timed alone, `--only <id>` (repeatable) on each of the four
  sides with the same ids: each run then takes seconds and not the whole nine
  benches' minutes, and `--ab` judges the named rows alone and says so after
  its verdict. Item (a) holds for each of the four sides whatever their length.
- (c) For each claimed row, both medians (`p50_ns`, each side's least over its
  three layouts) of each attempt and the spread of each side's two attempts
  (the greater over the lesser).

The tool's rule for a timing is a share and an absolute floor in both of two
attempts: a median over +5% and over 50 ns is a slowdown, a side's median
being the least over its three layouts, and a median under A's
by more than 5% and by more than 50 ns in both attempts is a win. Two builds of one source time
differently by their link layout alone
([#1346](https://github.com/Calhooon/bsv-rs/issues/1346)), so one build a side
judges the layout it drew as much as the change: the least of three takes out a
slow layout on either side, and three layouts of one tree judged against three
others name no row. A row whose whole median is under 50 ns cannot lose 50 ns,
so a timing of it shows nothing. A row flagged in one attempt alone is noise,
as the tool reads it; there is no appeal to a third attempt, nor to a fourth
layout chosen after the three are read.

**A row read by its counts.** A row over +5% in both attempts whose change is
not over 50 ns in both is one the rule's two bars disagree on, and the tool
names it `UNRESOLVED`. That can happen only to a short row: 5% of a row of
1000 ns or more is over 50 ns already. Where such a row is under 1000 ns on
both sides of both attempts (the floor of change over the share, 50 ns over
5%, computed from the two and written nowhere as a number) and the counts hold
a row of it, the tool names it `READ BY ITS COUNTS` with its figures, counts it
apart in the verdict's line and leaves it out of the verdict: a timing on a
shared runner does not resolve a row that short whatever its layout ("The
timing record, A against A", below), and its instructions and its heap blocks
and bytes, which are exact on every runner, judge it by "The rule" above. Two
limits hold. A row over +5% and over 50 ns in both attempts is a regression
whatever its time and whatever its counts say: equal counts never clear a
timing that two attempts agree on between two trees, since a cache or a layout
effect moves no count. And a row of a bench the counts read no row of
(`numbers_large`, the one bench of the tool's inventory that
`speed_stage1.py` excludes) has nothing else to judge it, so it stays
`UNRESOLVED`, as does a row with a median of 1000 ns or more on any side.
What the rule leaves: a short row slower by a real amount whose counts are
equal (180 to 200 ns in every attempt, +11.1% and +20 ns, by a cache, a branch
or a layout effect) is named with its figures, passes this comparison, and no
gate of the tree catches it. A timing is a confirmation and never a gate ("A
timing, when one is taken", above).

**The measurement the layouts rest on.** On 2026-12-07 the quiet host timed
the commit `156d4aa0` in five layouts (as built, and seeds 1 to 4 of
`tools/layouts/mkorder.py`), every function's instructions the same in each,
on 146 rows: the rows of `script_bench` and `script_spend` and three harnesses
of the interpreter's parse. Judged as one tree against itself, the rule of one
build a side named 1 of the 146 rows (+5.06%, in one of the 20 pairs of
builds); the least of three layouts a side named none (the largest difference
left over 50 ns in both attempts +2.4%). Of three slowdowns planted in the
code and read at +5.1 to +5.6%, one build a side named one and the least of
three named all three; neither named one read at +2 to +3%, which the 5% share
leaves out by design. One judgement of that measurement's 146 rows (every
instrument of its table "The minutes") took about 129 minutes on that host,
against about 43 with one build a side; a judgement of the whole bench
inventory takes three times the minutes of one build a side of it. The
entries of the table measured before that day stand as measured, under the
rule of one build a side. The measurement's parameters and tables are
[SPEED-LOOP-LAYOUTS.md](SPEED-LOOP-LAYOUTS.md).

**A memory row.** Every row the counts read carries its heap blocks and bytes,
read by the rule above. The two other kinds a change can claim (item 1,
item 4) are decided so:

- An allocation pin (a count of blocks or bytes that a test asserts, as
  `tests/memory_profiling.rs` does): a run repeats the count exactly, so it
  has no share and no floor. The pin is kept when its count at B is under its
  count at A and the test that holds it asserts B's count. An entry kept
  on a pin alone writes both counts and the count's change as a percent (the
  forms the test reads, under "The table").
- A sampled memory observation (the resident-set high water `run.json` keeps
  for `beef_stream`): the sampler does not repeat it exactly, and the counts do
  not read it. It is a timing's kind: kept when its value at B is under its
  value at A by more than 5% in both attempts of a timing taken as above, and
  stated as such.

An entry is `KEEP` when every row it claims is kept by its own kind's line, no
row of the counts reads `SLOWER`, and the guards are green. An entry that
claims a count row and a memory row is not kept on the memory row alone.

**What is not a speed change.** A change that gives up a check, a bound, a
refusal, a typed shape or one of the reference's answers for time is a design
decision, made by the independent reads of rule 13 of the root
[CLAUDE.md](../CLAUDE.md), and this loop does not decide it. If it is entered
here its verdict is `DECLINE` and its figures cell opens with
`not a speed change`.

## The table

One row an entry, oldest at the top. A cell with no value yet reads
`not measured`. Figures are copied from the record named in the last column
and are never measured again to fill a cell.

The entries entered before 2026-12-08 were decided, or left open, under the
rule of that day, which judged by the quiet host's timing; their figures are
their history and stay as recorded. An entry from that day on carries the
counts of its A and B, and a timing only where it brings one.

The record opens on 2026-12-02 and holds every change made for speed that
landed or was entered from that day on. A change made for speed before that
day is history and no entry: its figures live in its own entry of
[CHANGELOG.md](../CHANGELOG.md) (the `Performance:` headings) and in the record
that entry names; it becomes a row here only when it is measured again as a new
entry.

The forms the test reads. A kept or reverted entry writes
`pull request #<n>` in its Change cell, a commit's hex digits (7 to 40, lower
case) in a code span in A and in B, and figures that carry a percent sign. An
entry kept on an allocation pin alone writes the count's change as a percent
beside the counts (8 blocks to 5, 37.5% fewer), since the test reads the sign.
A declined entry carries figures with a percent sign or opens its Figures cell
with `not a speed change`. The entry made for an issue opens its Change cell
with the issue's number.

| Date | Change | Rows claimed | A | B | Figures | Verdict | Raw runs |
|---|---|---|---|---|---|---|---|
| 2026-12-02 | `PushDrop::lock` builds its locking script in one allocation, pull request #1211: one `Vec` sized from the field count, where the key's chunks and the fields stood in two lists | `Template Lock/PushDrop::lock (3 fields)`; the count of blocks of one lock of three fields (`tests/script_pushdrop_lock_one_allocation.rs`) | `8674d132` | `7490f03e` | The allocation pin: 8 blocks at A, 5 at B, asserted by the test. The counts of A against B (`speed-stage1.yml`, `script_bench` alone, one codegen unit, the system's linker), every reading exact on A, B and A': the claimed row 5,386 to 4,143 instructions (-23.08%), 12 to 9 blocks, 715 to 363 bytes, `FASTER`; one row not claimed, `Script Serialization/to_hex (PushDrop 10 fields)`, 9,392 to 9,594 instructions (+2.15%, +202), blocks and bytes unchanged, `SLOWER` (its routine is the serializer, which the change does not touch, run over the script the lock builds); `rows 18 moved 2 faster 1 slower 1 new 0 removed 0`, four rows not exact and none of them claimed. A row of the run reads `SLOWER`, so the counts do not meet `KEEP`: as a change that has landed its verdict is `REVERT`, entered with the pull request that takes it out (none is open yet) | `OPEN` | `docs/lanes/fix-pushdrop-alloc.md` (the record; its runs were taken at load on another host and it names no folder for them); run 48541800377 of `speed-stage1.yml` (its `stage1` job and artifact) |
| 2026-12-03 | The per-process hasher's integer writes: `SeededHasher` (`src/primitives/hash_state.rs`) overrides `write` alone, so `write_u8` and `write_usize` take the general byte path; the remedy named is a short-write path for `write_u8`, `write_u32`, `write_u64` and `write_usize`. Built by pull request #1548 | `Script Parsing/Script::from_asm (P2PKH)`; `beef_stream/structure/10000000` | `v0.9.0-beta.12` | `v0.9.0-beta.13` (`d3aec0f0`) | The slowdown that opens the entry, three runs a side on the quiet host, every run of one tree beyond every run of the other: +4.4% (431.7 to 450.8 ns) and +3.3% (13.45 to 13.90 ms), both traced to `60d87b1f` (#1166). The remedy is built: `write_u8`, `write_u32`, `write_u64` and `write_usize` take a short path whose state is the state `write` leaves for the integer's native-endian bytes, held by a differential test, `src/primitives/hash_state_short_write_tests.rs`. The remedy's counts: not measured | `OPEN` | `docs/lanes/fix-bench-entry.md` (the record; it names no folder for the runs) |
| 2026-12-03 | #601's opening step: the interpreter's in-place reader, the feature `a8-read-in-place` on against off | Time on `script_spend` and the script rows of `script_bench`; allocations on the many-opcode shape (the dhat pin) and on the conformance corpus | `d2b38cc1`, the feature off | `d2b38cc1`, the feature on | Measured on 2026-12-05 on the quiet host. `script_spend/seed_block`: -12.85% (30.79 to 26.84 ms), then -18.40% (32.92 to 26.86 ms, A's run in a slow stretch of the host); a harness reads -11.61% (six repeats, -11.49% to -11.93%). The 18 rows of `script_bench`: none moved; `Script Parsing/Script::from_binary (P2PKH)` was the tool's `UNRESOLVED` at +5.43% (+1.3 ns) then +5.35% (+1.2 ns) and is settled by five more interleaved repeats: +1.25 to +2.10 ns in each, never near the floor, in code the feature does not change. The conformance corpus by a harness, ten interleaved repeats: -4.44% over the whole evaluation (19.84 to 18.96 ms a pass), -5.83% on the vectors that build a `Spend`. Allocations of a pass: the seed 138,176,632 bytes in 778,348 blocks to 50,326,532 in 674,214 (63.58% fewer bytes, 13.38% fewer blocks); the corpus 15,669,431 in 181,662 to 11,204,025 in 151,439 (28.50% and 16.64% fewer); the pin's peak 10,694,778 bytes against 100,443. Proposed by #601's gate, and not decided by this entry: steps 4 to 7 are built (step 4, the fuzz target, came with step 3, so steps 5 to 7 are what is left) | `OPEN` | `docs/a8/measurement-601-read-in-place.md` (the record, with the load before each run) and `docs/a8/measurement-601-read-in-place.json` (every row of the four runs) |
| 2026-12-03 | #90's opening step (S0 of `docs/design/90-interpreter-speed.md`): the interpreter's profile at the tip, time and allocations by site, no line under `src/` changed | `script_spend` and `script_bench` by `tools/bench-compare --output`; a sampling profile of the seed workload; allocations per input by a counting allocator | `d2b38cc1` | `d2b38cc1` (a profile of one tree: no change) | Measured on 2026-12-05 on the quiet host. `script_spend/seed_block` at the tip: 30.79 ms a pass, 3.08 microseconds an input by the bench's row (3.05 in the harness; a second run read 32.92 ms in a slow stretch of the host). The seed's samples: construction 22.17%, `validate` 50.48%, the drop of a `Spend` 18.91%; the system allocator 36.59% in all. A pass of the seed allocates 138,176,632 bytes in 778,348 blocks: 64.16% of the bytes are the chunk list and its copies, 64.05% of the blocks the elements pushed. The conformance corpus's samples: `validate` 41.07% (signature verification 32.36%), construction 5.89%. The most each candidate could remove of the seed's time: S1 11.03%, S2 9.93%, S3 0.00% (1.16% of the corpus's), S4 1.90%, S5 11.01%. Proposed, and not decided by this entry: S3 and S4 are not built on these workloads; S1 waits on #601's verdict, since the in-place reader claims the same cost; S2 and S5 are worth a build | `OPEN` | `docs/a8/census-2026-12-05-script-spend.md` (the record) and `docs/a8/census-2026-12-05-script-spend.json` (its self-time, allocation-site and census tables); the bench's rows quoted (30.79 and 32.92 ms) are runs a1 and a2 of `docs/a8/measurement-601-read-in-place.json` |
| 2026-12-03 | #514's opening step: the share of the script numbers' arithmetic in the interpreter's time, read from the same profile run as #90's | The profile's number sites on the conformance corpus and the bench's scripts; the witness is #378's 16 MiB `OP_MUL` step | `d2b38cc1` | `d2b38cc1` (a profile of one tree: no change) | Measured on 2026-12-05 on the quiet host, by an instrumented copy of the tree (a sampler does not see an operand's length). The arithmetic opcodes are 7.79% of `validate` on the seed (3.72% of a pass) and 1.21% on the conformance corpus (0.53% of a pass); by the longest operand: 0 to 3 bytes 2.87% and 0.86%, 4 to 8 bytes 4.36% and 0.21%, 9 bytes and more 0.43% and 0.00%. A small inline form could save at most 3.45% of the seed's pass and 0.47% of the corpus's, under the loop's 5%. Neither workload exercises the large form (on the seed one arithmetic opcode a pass meets an operand of 32 bytes and every other is of 10 bytes or under; on the corpus none is past 5 bytes): its witness stays #378's step. Proposed, and not decided by this entry: step 2 is not built for speed on these workloads | `OPEN` | `docs/a8/census-2026-12-05-script-spend.md`, "#514: the script numbers' share, by operand size" |
| 2026-12-03 | #91's opening step (S1 of `docs/design/91-beef-streaming-memory.md`): the streaming BEEF reader's memory line, measured and judged by the comparison tool, no line under `src/` changed | The eighteen `family` rows of `memory` in `run.json`, printed by `benches/beef_stream_memory.rs`: three families (`count`, `bytes`, `outputs`) at 1, 10 and 100 MB, two modes each, an allocator's peak (`peak_alloc_bytes`) | `18067387` | `18067387` (a measurement of one tree: no change) | Measured on 2026-12-05 by dhat's count, which repeats to the byte (two runs, the eighteen rows equal) and is no time row: taken on an Apple M5 Max at a one-minute load of 12 to 34, not the quiet host. Peak heap bytes at 1, 10 and 100 MB. `bytes` (1,000 transactions at every size): `structure` 407,342, 425,342 and 568,816, a growth of 161,474 for a largest element of 99,999, inside the tool's bound of one element, one chunk and a slack (181,919): flat. `bytes`, `scripts`: 407,368, 425,368 and 897,915, a growth of 490,547, 4.9 times the largest element (491% of it): not flat by that bound (1.8 elements at 10 MB, 4.9 at 100 MB; at a fixed count the element and the body grow together, so the row cannot tell the one from a share of the other); the tool lists the row as known and holds it under 6 elements. `count` (1 KB links): 407,342, 2,665,262 and 20,728,622 in `structure`, 250.9 bytes an added entry at 10 MB and 205.3 at 100 MB, under the pin of 400 and not rising (`scripts` within 450 bytes of each). `outputs` (the bytes in outputs nothing spends): one pass 1,279,260, 10,290,475 and 100,372,445, the body's bytes; two passes 483,208, 501,208 and 673,965. The time rows of `beef_stream` and a resident-set figure at 100 MB: not measured | `OPEN` | `tools/bench-compare/tests/fixtures/memory_line_180673878.json` (the rows as printed); `benches/README.md`, "The memory line" (the rule) |
| 2026-12-03 | #92's opening step (S0 of `docs/design/92-sign-verify-throughput.md`): the signing and verification paths, measured at the tip with the new bench target `sign_paths` (`benches/sign_paths.rs`), no line under `src/` changed | `benches/transaction_sign_verify.rs` at the tip; a profile of `verify_100_p2pkh`; the seven rows of `sign_paths`: `sign_100_p2pkh_distinct_keys`, `verify_100_p2pkh_distinct_keys`, `public_key_of_a_fresh_key`, `cached_deriver_hit`, `cached_deriver_new_key_id_known_counterparty`, `wallet_create_signature_new_key_id`, `derive_private_key_100_key_ids_one_counterparty` | `5db36ebe` | `5db36ebe` (a measurement of one tree: no change; the rows of `sign_paths` ran over this library, which the pull request adding them leaves unchanged) | Measured on 2026-12-12 on an Apple M1 Max at a one-minute load of 6 to 8, not the quiet host, so a census and no timing. `transaction_sign_verify` at the tip: `sign_100_p2pkh` 8.194 ms (81.9 microseconds an input), `verify_100_p2pkh` 6.629 ms (66.3). The rows of `sign_paths`: 100 distinct keys sign in 7.819 ms (78.2 an input) and verify in 6.328 ms (63.3); a fresh key's public key 21.42 microseconds; the cached deriver's hit 520 ns and a new key ID for a counterparty it has met 48.18 microseconds, what the uncached deriver takes for one key ID (100 in 4.828 ms, 48.3 each), so no part of the counterparty's work is kept between key IDs; the wallet's signature with a new key ID 108.9 microseconds. The profile of `verify_100_p2pkh`, 20,835 samples inside `Transaction::verify`: `ecdsa::verify` 86.47%, of it the two-point multiplication 52.85% and inversions 12.69%; point decompression 15.95%, half the interpreter's read of the key (8.05%) and half a second read of the same key inside `ecdsa::verify` (7.90%); the allocator 1.84%, the sighash 0.52%, `hash160` 0.47%, the script parse 0.31%. The set-up of each `iter_batched` row builds only what its routine consumes, and the counts read that set-up with the routine: the signing row a copy of the unsigned transaction, each input holding the output it spends, with its 100 templates; the fresh key's row the key read from bytes; the cached deriver's miss and the wallet's row a new key ID, the wallet's arguments copying a protocol and a counterparty's public key made once. Criterion's timings leave every set-up out, so the census's figures stand; the signing row's inputs held their sources linked when it was taken. The counts of the new rows: not measured (one dispatch of `speed-stage1.yml` on the commit that lands them). Proposed, and not decided by this entry: S1 (about 21 of 78 to 82 microseconds an input to sign, and of a wallet signature's 109) and D1 (most of a new key ID's 48 and of the wallet's 109) first, then S3, S2 and D2; the second read of a key in `ecdsa::verify` (7.90% of verification) is a seventh candidate | `OPEN` | `docs/a8/census-2026-12-12-sign-paths.md` (the record, with the load, the commands and every row's interval) |
| 2026-12-03 | #93's opening step: merkle verification at depth 20 over 10,000 paths, recorded at the tip | `merkle_path/verify_depth20_10000` of `benches/merkle_path.rs` | not measured | not measured | not measured | `OPEN` | not measured |
| 2026-12-06 | #1347: `Memory/Shamir/recover_3_of_5` of `benches/memory_bench.rs` splits a fixed key with fixed draws (its coefficients, its seed and its coordinate draws), where it split a key drawn once a process with fresh draws, so the row's input is the same in every run; the row's figure in the Apple M1 entry of `benches/baseline.json` is recorded again from this tree. The `Shamir Secret Sharing` rows of `benches/primitives_bench.rs` read a fixed key the same way, every recovery row from shares split with fixed draws; their figures are not recorded again here | `Memory/Shamir/recover_3_of_5` | `df77d5e3` | `717837ef` (the tree measured: a commit of pull request #1375 before its landing commit, whose `memory_bench` measures the same code) | not a speed change: the bench's input changes, no line under `src/`. Measured on 2026-12-06 on the quiet host, one-minute load under 2 before each run, four runs a side interleaved by `--measure --only` (A, B, B, A, A, B, B, A): p50 at A 60,296, 54,640, 60,364 and 57,244 ns (greatest over least 10.5%), at B 59,295, 59,173, 59,168 and 59,226 ns (0.21%). The issue's command (`cargo bench --bench memory_bench -- 'Shamir/recover_3_of_5'`) twice a side: A 65.010 and 56.202 us (15.7%), B 59.398 and 59.332 us (0.11%). The recorded figure is B's third run | `DECLINE` | the pull request's body (the runs' figures and loads) |

## Known and not an entry

`wire_codec/relinquishOutput/request_decode` read +4.5% (129.3 to 135.1 ns)
in the same record (`docs/lanes/fix-bench-entry.md`): the wallet wire
reverses a txid's 32 bytes at one codec pair so that every wallet type holds
one typed id. That is a chosen cost of a typed shape. Taking it back is not a
speed change by the rule above.

## Rows added for a later entry

A bench added so that a later change has a row to claim is a measurement and
no entry: it claims nothing, and its figures enter a cell only as an entry's A
and B, measured by the rule above.

`numbers`, `numbers_mib` and `numbers_large` (#514;
[benches/README.md](../benches/README.md), "The number rows") time the
script numbers' arithmetic from 4 bytes to 16 MiB: one operation from its
operands' bytes to its result's, a loop of opcodes through `Spend`, and a
multiplication, a division and a remainder through `num-bigint` called
directly (`oracle`) and through `BigNumber` (`engine`) in one run, so that a
change of the number type is read against the same run's oracle as well as A
against B. A change behind a feature is measured on one tree, the feature off
as A and on as B (`--measure --extra-features <feature>`; `--ab` names the
feature and judges the rows by the same rule). `numbers_large` is not measured
on a hosted runner; its rows are the quiet host's.

`numbers/{mul,sqr,divrem}/{oracle,engine}/{4096,65536,1048576}` (#514) are the
number rows a count can hold above 256 KiB and the sizes a number
engine's ladder needs read (the six at 1 MiB a bench target of their own,
`numbers_mib`, under those names: the counts read it on a whole run and on a
change to `BigNumber`'s files, [benches/README.md](../benches/README.md),
"Which benches reach which modules"): the product, the square of two equal operands
(`OP_DUP OP_MUL`'s shape) and the quotient at 4 KiB and 64 KiB, one each side
of the transform multiply's crossover as the large form's design reads it
(`docs/a8/design-514-large-form.md`, section 3.6), and at 1 MiB. The counts build with fixed features, so they read an engine behind a
feature only once it is the default, and until then a change wholly in code
that feature gates is narrowed to no target; until then these rows are read with
`--measure --extra-features <feature>` on the quiet host, a confirmation and
never a gate.

`beef_payment` (#1183; [benches/README.md](../benches/README.md), "The
payment rows") reads two payment shapes through the streaming reader as a
payment check reads them: a payment-sized Atomic BEEF (`beef_payment/common`)
and a large payment held under a 600 KiB bound (`beef_payment/large`), its sizes
the ones `tests/bench_payment_fixtures.rs` holds. It
stands outside `tools/bench-compare`'s inventory and is counted by
`speed-stage1.yml` with every other bench target, so a release is read on its
instructions and on its heap blocks and bytes.

## Measured beside an open entry

Figures that bear on an open entry and are not its A against B on the quiet
host. None of them fills a cell and none decides the entry.

`PushDrop::lock` in one allocation (the entry of 2026-12-02):

- At load, on another host. The change's own record
  (`docs/lanes/fix-pushdrop-alloc.md`, "Measured on this host") gives three
  interleaved runs of each tree on an Apple M5 Max at a one-minute load of 4.1
  to 5.3, Criterion's median of each run: A 169.99, 174.55 and 172.99 ns; B
  118.27, 126.38 and 117.01 ns. By item (a) of a timing a timing taken at
  load is not a timing, and that record calls its host not quiet and leaves
  the quiet host's figure to be taken from the pushed head.
- Between two other trees. The record of the baseline entry's recording
  (`docs/lanes/fix-bench-entry.md`, "Not open") read the row at 228.4 ns on
  `76b4b321` against 266.6 ns at `v0.8.17`. The quiet host's comparison of
  2026-12-04 of the tag `v0.9.0` (`2183a04e`) against `v0.8.17` (`74826e56`),
  three interleaved runs of each tree, read it 13.6 percent faster, 265.6 to
  229.4 ns (the nanosecond figures are that run's; the closing comment of
  [#101](https://github.com/Calhooon/bsv-rs/issues/101) gives the method, the
  two trees and the percent, and no nanosecond figure). In both, the two trees differ by every change of the 0.9 line
  and not by this one alone, so neither pair is the entry's A (`8674d132`, the
  commit before the change) and B (`7490f03e`).

The entry's own A and B are counted by the rule since run 48541800377 of
`speed-stage1.yml` (its row in the table); a timing of them on the quiet host,
when one is taken, is a confirmation.

## The timing record, A against A

The timing record is `bench.yml`'s A/B: it holds no tag and judges no change
(the counts do, "The rule" above), save a row whose counts are not exact on
two runs of a release. Its two trees are built by one recipe
([#1346](https://github.com/Calhooon/bsv-rs/issues/1346)): each a worktree of
the checkout beside the other at one depth (`bench-head`, `bench-base`), each
with a target dir of one shape (`bsv-rs-bench-target-head`, `-base`), both
under one set of flags (`AB_RUSTFLAGS`, `-Dwarnings --cap-lints=warn`; under
the cap `-Dwarnings` denies nothing, so neither build stops on a lint), one
toolchain and one profile, both through the head's tool run from the head's
tree (`tests/arch_bench_ab_1107.rs`,
`both_trees_of_the_ab_are_built_by_one_recipe_1346`). Until then the base was
built in another directory and target dir with `RUSTFLAGS=''` and the head in
the checkout under `-Dwarnings`. Each side of each attempt is measured in
three link layouts by `tools/layouts/measure.py` (lld's ordering file on the
x86_64 Linux runner), and a row's median for that side is the least of its
three, as item (b) of "A timing, when one is taken" reads the quiet host
(`the_hosted_ab_reads_each_side_at_the_least_of_three_layouts_1346`); until
then the A/B built each side once. The five runs of 2026-12-10 below ran
before that change, each side built once; the six from 2026-12-11 after it.

Whether two builds of one source still time apart on a hosted runner is read
by five A against A dispatches on the tip, each with a base whose measured
sources are the tip's: no file cargo builds differs (no path under `src/`,
`build.rs`, `Cargo.toml` or `benches/` save a Markdown guide there), which
`git diff --quiet <base> <tip> -- src benches build.rs Cargo.toml ':(exclude)benches/*.md'`
answers. `bench.yml` takes the `bench_base` input as given and checks no
path; whoever dispatches picks the base, and the run's `builds:` line then
says whether the two trees built one code:

```sh
gh workflow run bench.yml --ref main -f bench_base=<base>
```

The record is held when the five runs name no row as `FAIL` or `UNRESOLVED`.
A row the tool names `READ BY ITS COUNTS` is neither ("A row read by its
counts", above): the record is the timing's, and that row is the counts' to
judge.
Each run is a row of the table below, with its run id and every row the run
named over +5% in either attempt (none: `none`).

| Date | Run id | Head | Base | Rows named in attempt 1 | Rows named in attempt 2 | The summary's A/B line |
|---|---|---|---|---|---|---|
| 2026-12-10 | 48507668136 | `e4f48808` | `644824c8` | 14 rows: `numbers/small/add/16` +11.51%; `numbers/small/add/4` +6.48%; `numbers/small/add/9` +8.17%; `numbers/small/mul/8` +9.16%; `wire_codec/discoverByAttributes/result_decode` +5.85%; `wire_codec/discoverByIdentityKey/request_decode` +6.27%; `wire_codec/discoverByIdentityKey/request_encode` +12.31%; `wire_codec/discoverByIdentityKey/result_decode` +5.99%; `wire_codec/internalizeAction/request_encode` +6.96%; `wire_codec/listCertificates/result_encode` +8.73%; `wire_codec/listOutputs/result_decode` +5.06%; `wire_codec/proveCertificate/request_decode` +5.35%; `wire_codec/revealCounterpartyKeyLinkage/request_encode` +6.82%; `wire_codec/revealCounterpartyKeyLinkage/result_decode` +5.13% | 10 rows: `numbers/small/mul/8` +8.43%; `Script Serialization/to_binary (PushDrop 10 fields)` +54.20%; `wire_codec/discoverByIdentityKey/request_encode` +11.33%; `wire_codec/discoverByIdentityKey/result_encode` +7.51%; `wire_codec/getPublicKey/request_encode` +7.58%; `wire_codec/listActions/result_encode` +29.00%; `wire_codec/listOutputs/request_decode` +5.08%; `wire_codec/proveCertificate/request_decode` +11.14%; `wire_codec/revealCounterpartyKeyLinkage/request_encode` +13.16%; `wire_codec/revealSpecificKeyLinkage/result_encode` +20.75% | `A/B: UNRESOLVED (0 rows over in both attempts; 4 unresolved); memory line PASS: 0 rows not flat; 1 rows known not flat` |
| 2026-12-10 | 48522158933 | `e4f48808` | `644824c8` | 2 rows: `wire_codec/listActions/result_encode` +7.79%; `wire_codec/proveCertificate/result_decode` +5.06% | 7 rows: `numbers/spend_loop/OP_DIV/8` +5.54%; `numbers/spend_loop/OP_DIV/9` +7.80%; `Script Serialization/to_hex (PushDrop 10 fields)` +51.91%; `wire_codec/acquireCertificate/result_encode` +14.01%; `wire_codec/listActions/request_encode` +16.09%; `wire_codec/listOutputs/result_encode` +27.39%; `wire_codec/relinquishOutput/request_encode` +31.95% | `A/B: PASS (0 rows over in both attempts; 0 unresolved); memory line PASS: 0 rows not flat; 1 rows known not flat` |
| 2026-12-10 | 48537154500 | `e4f48808` | `644824c8` | 9 rows: `Memory/Shamir/split_3_of_5` +22.19%; `Memory/Shamir/split_5_of_10` +16.18%; `Symmetric Encryption/encrypt/4096 bytes` +12.95%; `wire_codec/acquireCertificate/request_encode` +10.92%; `wire_codec/listCertificates/request_encode` +7.21%; `wire_codec/listCertificates/result_encode` +16.64%; `wire_codec/proveCertificate/request_decode` +12.78%; `wire_codec/relinquishCertificate/request_encode` +7.64%; `wire_codec/revealSpecificKeyLinkage/request_encode` +8.53% | 4 rows: `Memory/Signing/ecdsa_sign` +14.46%; `Script Serialization/to_binary (PushDrop 10 fields)` +5.44%; `Template Lock/P2PKH::lock` +5.10%; `wire_codec/listOutputs/request_decode` +5.18% | `A/B: PASS (0 rows over in both attempts; 0 unresolved); memory line PASS: 0 rows not flat; 1 rows known not flat` |
| 2026-12-10 | 48551907776 | `e4f48808` | `644824c8` | 10 rows: `wire_codec/acquireCertificate/request_decode` +6.10%; `wire_codec/decrypt/request_encode` +6.15%; `wire_codec/discoverByAttributes/request_decode` +6.70%; `wire_codec/discoverByAttributes/result_encode` +8.02%; `wire_codec/internalizeAction/request_decode` +5.54%; `wire_codec/listCertificates/request_encode` +7.43%; `wire_codec/listCertificates/result_encode` +12.10%; `wire_codec/proveCertificate/request_decode` +7.85%; `wire_codec/relinquishOutput/request_encode` +13.09%; `wire_codec/verifyHmac/request_encode` +5.45% | 11 rows: `Key Derivation/PrivateKey::derive_child` +14.49%; `Memory/KeyDerivation/brc42_derive_child` +17.75%; `Script Serialization/to_hex (PushDrop 10 fields)` +42.30%; `wire_codec/discoverByIdentityKey/result_encode` +11.57%; `wire_codec/listCertificates/request_encode` +9.00%; `wire_codec/listCertificates/result_decode` +7.72%; `wire_codec/listCertificates/result_encode` +10.70%; `wire_codec/proveCertificate/request_decode` +7.39%; `wire_codec/relinquishCertificate/result_decode` +10.31%; `wire_codec/relinquishOutput/request_encode` +17.67%; `wire_codec/revealCounterpartyKeyLinkage/request_encode` +9.81% | `A/B: UNRESOLVED (0 rows over in both attempts; 4 unresolved); memory line PASS: 0 rows not flat; 1 rows known not flat` |
| 2026-12-10 | 48567737871 | `e4f48808` | `644824c8` | 5 rows: `Script Serialization/to_binary (PushDrop 10 fields)` +52.31%; `wire_codec/acquireCertificate/result_decode` +7.06%; `wire_codec/listCertificates/request_encode` +6.00%; `wire_codec/listOutputs/request_encode` +22.56%; `wire_codec/relinquishOutput/request_encode` +8.20% | 8 rows: `numbers/small/add/9` +7.51%; `Script Serialization/to_binary (PushDrop 10 fields)` +50.12%; `wire_codec/acquireCertificate/result_encode` +5.32%; `wire_codec/listActions/result_encode` +23.40%; `wire_codec/listCertificates/request_encode` +5.99%; `wire_codec/listCertificates/result_encode` +7.05%; `wire_codec/relinquishOutput/request_encode` +20.84%; `wire_codec/revealSpecificKeyLinkage/result_encode` +15.11% | `A/B: UNRESOLVED (0 rows over in both attempts; 3 unresolved); memory line PASS: 0 rows not flat; 1 rows known not flat` |
| 2026-12-11 | 48725985010 | `d33a4033` | `cfcbfadb` | 4 rows: `Key Generation/PrivateKey::random` +17.59%; `wire_codec/acquireCertificate/result_decode` +8.30%; `wire_codec/encrypt/request_encode` +6.07%; `wire_codec/revealCounterpartyKeyLinkage/request_encode` +7.38% | 4 rows: `wire_codec/encrypt/request_encode` +6.02%; `wire_codec/listActions/request_decode` +8.58%; `wire_codec/revealCounterpartyKeyLinkage/request_encode` +6.66%; `wire_codec/verifySignature/request_encode` +6.20% | `A/B: UNRESOLVED (0 rows over in both attempts; 2 unresolved); memory line PASS: 0 rows not flat; 1 rows known not flat` |
| 2026-12-11 | 48877867723 | `954dda3c` | `e4fe0d44` | 1 row: `wire_codec/relinquishOutput/request_encode` +10.78% | 1 row: `wire_codec/discoverByIdentityKey/request_encode` +13.16% | `A/B: PASS (0 rows over in both attempts; 0 unresolved; 0 read by their counts); memory line PASS: 0 rows not flat; 1 rows known not flat` |
| 2026-12-12 | 48938019959 | `88a88d88` | `1b719510` | 5 rows: `numbers/spend_loop/OP_DIV/9` +7.80%; `wire_codec/acquireCertificate/request_encode` +9.90%; `wire_codec/discoverByAttributes/result_encode` +5.29%; `wire_codec/listOutputs/request_decode` +6.29%; `wire_codec/relinquishOutput/request_encode` +26.01% | 5 rows: `wire_codec/discoverByIdentityKey/request_decode` +8.47%; `wire_codec/getHeaderForHeight/request_decode` +5.36%; `wire_codec/proveCertificate/request_decode` +6.02%; `wire_codec/proveCertificate/request_encode` +9.12%; `wire_codec/revealCounterpartyKeyLinkage/request_encode` +6.04% | `A/B: PASS (0 rows over in both attempts; 0 unresolved; 0 read by their counts); memory line PASS: 0 rows not flat; 1 rows known not flat` |
| 2026-12-13 | 49052073256 | `db9c050c` | `8e2a05fb` | 39 rows: `Key Derivation/PrivateKey::derive_child` +5.19%; `Memory/Encryption/aes_gcm_decrypt/16384 bytes` +5.17%; `Memory/Encryption/aes_gcm_encrypt/16384 bytes` +5.67%; `Memory/KeyDerivation/ecdh_shared_secret` +5.42%; `Memory/Shamir/split_5_of_10` +6.02%; `Schnorr Proofs/Schnorr::verify_proof` +5.32%; `Script Parsing/Script::truncated_push (1,000 OP_PUSHDATA1 pushes of 100 bytes)` +5.18%; `Script Serialization/to_asm (P2PKH)` +5.90%; `Shamir Secret Sharing/recover_private_key (2 of 3)` +5.69%; `Shamir Secret Sharing/recover_private_key (3 of 5)` +7.00%; `Signing/P256PrivateKey::sign_hash` +5.06%; `beef_stream/scripts/10000000` +9.32%; `beef_stream/structure/1000000` +5.70%; `beef_stream/structure/10000000` +5.28%; `sha256_hmac` +7.10%; `wire_codec/createAction/request_encode` +6.08%; `wire_codec/createHmac/request_encode` +7.50%; `wire_codec/createHmac/result_encode` +6.84%; `wire_codec/decrypt/request_decode` +5.62%; `wire_codec/decrypt/result_decode` +6.21%; `wire_codec/discoverByAttributes/request_decode` +7.44%; `wire_codec/discoverByIdentityKey/request_decode` +5.73%; `wire_codec/discoverByIdentityKey/request_encode` +6.88%; `wire_codec/discoverByIdentityKey/result_decode` +8.14%; `wire_codec/encrypt/request_decode` +5.43%; `wire_codec/encrypt/request_encode` +13.81%; `wire_codec/encrypt/result_encode` +8.60%; `wire_codec/getNetwork/result_decode` +5.68%; `wire_codec/getVersion/request_decode` +5.16%; `wire_codec/internalizeAction/request_decode` +6.95%; `wire_codec/isAuthenticated/request_encode` +6.10%; `wire_codec/listOutputs/request_decode` +9.10%; `wire_codec/revealCounterpartyKeyLinkage/request_encode` +15.20%; `wire_codec/revealCounterpartyKeyLinkage/result_encode` +6.82%; `wire_codec/revealSpecificKeyLinkage/request_decode` +5.83%; `wire_codec/revealSpecificKeyLinkage/request_encode` +16.55%; `wire_codec/revealSpecificKeyLinkage/result_decode` +5.04%; `wire_codec/revealSpecificKeyLinkage/result_encode` +5.03%; `wire_codec/waitForAuthentication/request_decode` +5.04% | 11 rows: `Key Generation/PrivateKey::public_key` +7.16%; `Memory/Encryption/aes_gcm_decrypt/64 bytes` +5.35%; `Template Lock/P2PK::lock` +10.93%; `wire_codec/acquireCertificate/request_decode` +9.23%; `wire_codec/createHmac/request_encode` +5.73%; `wire_codec/createHmac/result_encode` +7.68%; `wire_codec/decrypt/request_encode` +5.01%; `wire_codec/discoverByAttributes/request_decode` +8.93%; `wire_codec/discoverByIdentityKey/request_decode` +15.46%; `wire_codec/encrypt/request_encode` +5.75%; `wire_codec/listCertificates/result_encode` +10.28% | `A/B: PASS (0 rows over in both attempts; 0 unresolved; 5 read by their counts); memory line PASS: 0 rows not flat; 1 rows known not flat` |
| 2026-12-13 | 49129768884 | `2b528612` | `f8b987bb` | 8 rows: `wire_codec/acquireCertificate/request_encode` +10.21%; `wire_codec/listActions/request_encode` +24.05%; `wire_codec/listActions/result_encode` +10.87%; `wire_codec/listOutputs/result_encode` +15.73%; `wire_codec/proveCertificate/request_encode` +12.01%; `wire_codec/relinquishOutput/request_encode` +28.54%; `wire_codec/revealCounterpartyKeyLinkage/request_encode` +6.07%; `wire_codec/revealSpecificKeyLinkage/result_decode` +7.41% | 4 rows: `wire_codec/acquireCertificate/request_encode` +6.53%; `wire_codec/acquireCertificate/result_encode` +6.08%; `wire_codec/listOutputs/request_decode` +7.14%; `wire_codec/listOutputs/request_encode` +15.53% | `A/B: PASS (0 rows over in both attempts; 0 unresolved; 1 read by their counts); memory line PASS: 0 rows not flat; 1 rows known not flat` |
| 2026-12-13 | 49161366670 | `c8c5c4e8` | `dad10174` | 5 rows: `wire_codec/discoverByAttributes/result_encode` +9.58%; `wire_codec/listActions/result_encode` +8.28%; `wire_codec/listOutputs/result_encode` +7.88%; `wire_codec/proveCertificate/request_encode` +10.02%; `wire_codec/relinquishOutput/request_encode` +15.12% | 3 rows: `wire_codec/encrypt/request_encode` +5.60%; `wire_codec/internalizeAction/request_encode` +6.33%; `wire_codec/revealCounterpartyKeyLinkage/request_encode` +6.97% | `A/B: PASS (0 rows over in both attempts; 0 unresolved; 0 read by their counts); memory line PASS: 0 rows not flat; 1 rows known not flat` |

The five rows of 2026-12-10 are the runs after the recipe, and they do not hold the
record. Each was dispatched on 2026-12-10 on a branch at `e4f48808`, a commit
of `main`, against the base `644824c8`, whose measured sources are
`e4f48808`'s, and each ran the workflow `main` held when they were recorded
(no line of `bench.yml`, `tools/bench-compare` or `tools/layouts` differs
between `e4f48808` and `dba35d81`). `e4f48808` was the tip of `main` when the
run of 08:45Z started and no longer when the other four started (the next
commit of `main` came at 09:54Z), and none was dispatched with `--ref main` as
the record's dispatch asks, so the record's five runs are still to come. Three
runs end `UNRESOLVED` and two `PASS`; none ends `FAIL`. The three that end
`UNRESOLVED` ran on Intel Xeon 6975P-C runners and the two that pass on AMD
EPYC 7763 runners. Every row they leave unresolved times under 1 us, is over
+5% in both attempts and is over 50 ns in at most one; the run's log names
each with its two figures.

The row of 2026-12-11 is the one run since the three layouts, dispatched on
`main` at `d33a4033` against `cfcbfadb`, whose measured sources are
`d33a4033`'s; the run's `builds:` line reads the two trees as one code (33
bench binaries in 3 layouts, each `.text` equal on both sides). It ran on an
AMD EPYC 9V74 runner and ended `UNRESOLVED` on two rows:
`wire_codec/encrypt/request_encode`, 209.32 to 222.02 ns then 210.89 to
223.58 ns (+6.07% and +6.02%, +12.7 ns each), and
`wire_codec/revealCounterpartyKeyLinkage/request_encode`, 123.29 to 132.39 ns
then 123.92 to 132.17 ns (+7.38% and +6.66%, +9.1 and +8.3 ns). So the least
of three layouts does not resolve such a row either, on a third processor
model.

**What the six runs say of a short row.** Read together from their saved
`run.json` files (257 rows a run), the six runs left 13 rows over +5% in both
attempts, nine distinct rows, in four runs on three processor models, and none
over 50 ns in both. The greatest median any of the 13 held, on either side of
either attempt, is 676.09 ns (`wire_codec/proveCertificate/request_decode` in
run 48507668136, 641.77 to 676.09 ns then 598.48 to 665.14 ns), and that row's
greatest median in any of the six runs is 994.80 ns: no row with a median over
676.09 ns was named over in both attempts by any of the six. The time floor of
"A row read by its counts" is not taken from those figures; it is the rule's
own, 50 ns over 5%, 1000 ns, the time from which 5% of a row is over 50 ns, so
no row at or over it can be of the class at all, and the six runs' rows stand
under it by a third (676.09 against 1000). Under it today are 151 of the 257
rows by run 48725985010's medians (149 to 157 by the other five's, the
runners' speeds differing), and every one of the 257 is a row of the counts
under the same id: run 48744332669 of `speed-stage1.yml`, every bench target,
holds 259 rows, the 257 and the two of `beef_payment`, none of them not exact.
Judged again on the six runs' saved medians by the rule above, each of the six
ends `PASS` with no row unresolved and 4, 0, 0, 4, 3 and 2 rows read by their
counts; run 48122190705 (`c3d5c13c` against `0ba6557e`, two different trees,
an AMD EPYC 7763) keeps its `FAIL` and each of its nine regressions by name,
seven of them rows over 1000 ns and two short rows over 50 ns in both
attempts, its twelve unresolved rows read by their counts.

The last five rows are the record. Each was dispatched with `--ref main`, so
its head is the tip of `main` when it started (the run's `head_branch` is
`main` and its `head_sha` the head below), each after the A/B read a short row
by its counts, and each against a base among the head's ancestors whose bench
code is the head's: every run's `builds:` line reads `same code` (33 bench
binaries in 3 layouts in the first three, 36 in the last two, each `.text`
equal on both sides). In each the measured sources are equal by the command
above; in two of them a guide under `benches/` differs, which cargo does not
build (`benches/CLAUDE.md` between `f8b987bb` and `2b528612`,
`benches/README.md` between `dad10174` and `c8c5c4e8`). Each ends `PASS`,
none names a row `FAIL` or `UNRESOLVED`, and 0, 0, 5, 1 and 0 rows are read by
their counts, every one of them under 1000 ns. They ran on three processor
models: run 48877867723 and the last two on Intel Xeon 6975P-C, run
48938019959 on AMD EPYC 9V74, run 49052073256 on AMD EPYC 9V45. So two builds
of one source, built by one recipe and read at the least of three layouts, no
longer time apart on a hosted runner by more than the rule allows.

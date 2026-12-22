# The speed loop's record

Every change made to this crate for speed is entered here, read A against B
by its counts on hosted runners, and kept or not by the rule below
([#1183](https://github.com/Calhooon/bsv-rs/issues/1183)). The pieces it
points at are older than it: the benches and the comparison tool
([benches/README.md](../benches/README.md), `tools/bench-compare`), the record
of a machine's figures (`benches/baseline.json`), the allocation rows
(`tests/memory_profiling.rs`) and the hosted comparison (`bench.yml`).
`tests/arch_speed_loop_record_1183.rs` holds the form of this page and of
every entry's file.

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
  only finding is such rows and claims none of them is green and is read for
  every other row; a row that one read of a side holds and the other does not
  (A without A', or the reverse) is a missing cell, still refused, and a
  claimed row that is new or removed is named `CANNOT COMPARE` and makes the
  run's verdict `UNJUDGED`. A bench target that B's manifest no longer declares is not counted at all (the plan reads B's manifest), so the script names none of its rows: its rows are the removed list, named by the reader from A's run or A's bench list. A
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
   code it replaces, and the mutation pass over the changed lines. One
   dispatch runs every guard but the differential on the hosted runners,
   `gh workflow run speed-guards.yml --ref main -f base=<A> -f head=<B> -f rows='<id>; <id>'`
   (#1344; the ids separated by semicolons, as an id holds spaces and
   commas): the conformance corpus and the node's fixtures (the `vectors`
   step of each commit's own `ci.yml`) and the node oracle's harness at each
   commit's own pin, on A and on B; and the nightly's probe of the diff from
   A to B, dispatched and waited for, a red probe cancelling the run's jobs
   still running. The wait (`speed_guards.py probe-wait`) reads the probe's
   run once a minute and reads again after a failed call to the API (one
   `HTTP 502` cancelled run 50569713389 with its probe healthy); fifteen
   failed reads in a row end it as `unread`, which fails the probe's job
   and cancels nothing: only a probe that concluded, and not `success`,
   stops the run. No timed fuzz is a guard (since 2026-12-19): it judges the
   line, not the change, the same targets on the same corpus whichever pair
   is guarded, so it runs on its own, on the line
   once a day and on each release head (`nightly.yml`'s `fuzz_only`,
   `docs/NIGHTLY.md`), and the change's fuzz targets are judged before it
   lands by the required replay of their stored corpus (`ci.yml`'s `fuzz
   corpus replay`). Each guard's cell names the
   run's attempt, and the verdict reads the newest attempt's cell of each
   guard and side, so a re-run of the failed jobs is judged by its
   own cells. A cell of an earlier attempt counts only where its guard's job
   ended `success` in the verdict's attempt: a job that ran in it and did not
   succeed may have left no cell (its upload failed, its runner was lost), so
   its earlier cell is red, a side of it not re-run as well (a re-run of all
   jobs judges such a pair whole). Its artifact `guards` holds
   `guards.json`, every guard with its verdict (B's; A's outcome beside it),
   and the run is red when a guard is, naming it. A guard run on both commits is red when A's and
   B's pins differ (the corpus and fixture commits `ci.yml` names, its
   `vectors` step, the shared vectors, the conformance census files and
   every test file either commit's `vectors` step runs, the node oracle's
   pin and column), naming them: a speed change moves no pin,
   and a pair that must move one is measured after the pin has landed on its
   own. The probe's guard is green where the probe's run is: its evidence
   complete, every mutant of the diff judged and none left alive by its
   confirmations (a probe of a diff is red on a missed mutant,
   `docs/NIGHTLY.md`); the run is linked from `guards.json` and read before
   the `KEEP`. The probe's shards of the number files run their tests at
   opt-level 1, which moves their seconds and no verdict (`docs/NIGHTLY.md`,
   "The number surface's tests run at opt-level 1"). The differential is the change's own test.

| Verdict | When |
|---|---|
| `KEEP` | The change claims speed; every claimed row reads `FASTER` by its counts; no row of the run reads `SLOWER` but a row a revert's counts acquit ("A revert is counted", below); every claimed row's counts are exact on the run; the guards are green. The entry names the pull request that landed it, and the changelog entry of that pull request carries the counts |
| `REVERT` | The change had landed and its counts do not meet `KEEP`. The entry names the pull request that takes it out |
| `DECLINE` | The change had not landed and its counts do not meet `KEEP`, or it is not a speed change, or it is an opening count (both below). What was tried and its counts stay in the table |
| `OPEN` | Entered and not yet decided: not counted, or counted with a claimed row the run cannot judge (its counts not exact), which holds the entry open until a run reads it exact and the entry says how |

There is no appeal to a run chosen after one is read: a count repeats, so a
second dispatch is taken only where the first could not judge a row. A change
that does not win is recorded and dropped that day, and may be entered again as
a new entry when the change itself is different.

**A revert is counted.** A `REVERT` is itself a change on a measured path,
and it is counted before it lands: one dispatch of `speed-stage1.yml`, A the
line's tip that holds the change and B that same tree with the change's own
diff inverted and nothing else changed under `src/` or `benches/`, in
`Cargo.toml` or in `Cargo.lock`. Where the change's own run read a row it does
not claim `SLOWER`, the rise is the change's unless the revert's counts acquit
that row.
The revert's counts acquit the row when all of these hold:
every reading of the row is exact on the revert's run, at A, at B and at A';
at B the row's instructions are not below its instructions at A by any amount,
and its heap blocks and heap bytes are not below theirs at A; and the run is
another than the change's own. A row the change claims is never acquitted.
An acquitted row's rise was not the change's: the change is not reverted, and
its verdict is `KEEP` when every row it claims reads `FASTER` on its own run,
no other row of that run reads `SLOWER` but an acquitted one, and the guards
are green. The entry gives the row's readings on the change's run and its
counts at A and at B of the revert's run in the form the test reads (under
"The table"). A claimed row that does not read `FASTER` is untouched by this.
The revert's counts are the counts every change on a measured path brings,
taken once; they are no second dispatch of the change's own pair.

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
- The streaming reader's memory line (the allocator's peaks
  `benches/beef_stream_memory.rs` prints, #91): not read by the counts, and
  judged by `tools/bench-compare` in every run it compares. At a fixed count
  of entries a row's peak, less the script bytes of the outputs the reader
  reports as retained, may grow with the BEEF by at most its mode's factor
  times its largest element (1 in `structure`, 2 where scripts run), one read
  chunk and the tool's slack. A row past that fails the run. No row
  is let past it; the rule in full and its figures are `benches/README.md`,
  "The memory line".

An entry is `KEEP` when every row it claims is kept by its own kind's line, no
row of the counts reads `SLOWER` but a row a revert's counts acquit, and the
guards are green. An entry that
claims a count row and a memory row is not kept on the memory row alone.
A landed change whose own run of every target reads a row `SLOWER` is
reverted, or mended by a change that follows it; its entry then stays `OPEN`,
naming those rows, until a run of every target on the pair of its A and the
mending change's commit on the line reads none of them `SLOWER`, and then
reads `KEEP` naming both runs.
Where a claimed row of such an entry does not read `FASTER` on both runs, and
the second reads no row `SLOWER`, its `KEEP` claims the claimed rows that do,
at least one, and nothing else, the entry naming them after `kept:` and every
other claimed row after `not kept:`; where its own change moved a pin, so that
no guards run can judge its pair, the guards are green when it names after
`the guards:`, each by its run, a guards run of the change red for that pin
alone, every guard `success` on both its sides, the conformance and
node-oracle guards' `success` on the landed commit, the mend's probe with no
mutant missed, and the conformance totals and the node's column unchanged from
its A to the mend. A change that has not landed is still judged whole on its
one run, and a landed change whose `SLOWER` rows nothing mends is still
`REVERT`.

**What is not a speed change.** A change that gives up a check, a bound, a
refusal, a typed shape or one of the reference's answers for time is a design
decision, made by the independent reads of rule 13 of the root
[CLAUDE.md](../CLAUDE.md), and this loop does not decide it. If it is entered
here its verdict is `DECLINE` and its figures cell opens with
`not a speed change`.

**An opening count.** An entry made for an issue's opening step, which
counts the rows of one tree and changes no line, is settled once a hosted run
reads its rows exact on A and A': its verdict is `DECLINE`, and its figures
cell opens with `an opening count`. Its two sides are one commit and one
build: no feature, flag or recipe differs between A and A'. A side measured
with a feature, a flag or a recipe the other lacks says so beside its commit
(`` `d2b38cc1`, the feature on ``), and that entry is no opening count. It
names no pull request, and it claims no gain on the rows it counts: that gain
is claimed by the entries that changed the path. The phrase marks the settled
count alone: an entry still `OPEN`, or under any verdict but `DECLINE`, does
not open with it.

## The run's verdict

A run of `speed-stage1.yml` ends by one line, printed in its last step after
`stage1.json` is uploaded (so the record is kept whatever the line says) and
written to the run's summary with the rows it names: the run's colour is that
line, by `speed_stage1.py verdict`, which reads each row by "Each row's
reading" above with the script's own bounds (#1183).

| Line | When | Colour |
|---|---|---|
| `VERDICT: KEEP` | rows claimed; every claimed row reads `FASTER` and no row reads `SLOWER` | green |
| `VERDICT: DROP (claimed not faster: <rows>; slower: <rows>)` | rows claimed; a claimed row is not `FASTER`, or a row reads `SLOWER` | red |
| `VERDICT: LEVEL` | no row claimed; no row reads `SLOWER` | green |
| `VERDICT: SLOWER (<rows>)` | no row claimed; a row reads `SLOWER` | red |
| `VERDICT: RECORD ONLY` | the two sides built with different features: a record that judges nothing | green |
| `VERDICT: UNJUDGED (<why>)` | the comparison refused or not written; a row not exact on the run, claimed or not; a claimed row not read, or read on one side alone | red |
| `VERDICT: NO ROW READ (<why>)` | no refusal, and no row compared on A, B and A': no bench target selected, every row read on one side alone, or the targets counted listed no row | red |

A run that cannot judge its rows is never green, but a `RECORD ONLY` run,
which judges none: a row not exact could hide a `SLOWER` reading, so
`UNJUDGED` comes before every other word, save that a refusal is read first
(itself `UNJUDGED`), `NO ROW READ` next and `RECORD ONLY` after it, before
any row not exact; the case (b) above says how such a row is read again. A
run that compared no row measured nothing, so it is `NO ROW READ` and red,
never `LEVEL`: its `rows 0` would otherwise read as a change that moved
nothing (#1183). A run that claims no row and compares one is the reading of
"A change that claims no speed": it is `LEVEL` or `SLOWER`, and a `FASTER`
row of it claims nothing. A row is named in backticks, as an id
holds spaces and commas.

What a reader of a run's colour must know: green says the run's own rows meet
the line, and red says they do not or could not be read; neither is an entry's
verdict by itself. An entry is still `KEEP` on a `DROP` run whose only `SLOWER`
rows a revert's counts acquit ("A revert is counted", above), since that is a
reading of two runs; a claim of a kind the counts do not read (an allocation
pin or a sampled memory observation, "A memory row") is not given to the
`rows` input, which would read it as a claimed row not read; and a release's
run (`RELEASING.md` step 4) that is red `SLOWER` holds the tag only for a
`SLOWER` row its changelog entry does not state. No run is read as a verdict
by its colour before the line is read.

## The table

Each entry is a file of its own under [speed-loop.d/](speed-loop.d/), named
`<date>-<number>-<slug>.md`: the entry's Date cell, the number of the issue
it is made for (of the pull request that built it, for an entry made for no
issue) and a few words, so two entries never share a name and the folder
lists them oldest first. The file holds the table's header, its rule line and
the entry's one row, then, where the entry has them, its paragraphs under
`## Measured beside the entry` (a table of figures may stand among them; a
row shaped as an entry's may not). A change that enters a speed entry adds its
file and a change that settles one edits that file alone: no line of this
page moves for either, so two pull requests that each enter or settle an
entry never meet in one file. The table whole is printed, oldest at the top,
by one command, and no copy of it is kept:

```sh
awk 'NR <= 2 || FNR == 3' docs/speed-loop.d/*.md
```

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
that entry names; it becomes an entry only when it is measured again as a new
entry.

The forms the test reads. A kept or reverted entry writes
`pull request #<n>` in its Change cell, a commit's hex digits (7 to 40, lower
case) in a code span in A and in B, and figures that carry a percent sign. An
entry kept on an allocation pin alone writes the count's change as a percent
beside the counts (8 blocks to 5, 37.5% fewer), since the test reads the sign.
A declined entry carries figures with a percent sign or opens its Figures cell
with `not a speed change`. An entry whose Figures cell opens with
`an opening count` is `DECLINE`, names in A one commit alone and in B the same
commit alone or followed by a note in parentheses (one commit and one build),
and no pull request in its Change cell; a declined entry that names one commit
and one build so opens its Figures cell so. The entry made for an issue
opens its Change cell with the issue's number. A kept entry whose Figures cell names a row
`SLOWER` writes, for each row the revert's counts acquit, one clause:
``acquitted: `<row>`, the revert's counts, run <id>, every reading exact: at A
<n> instructions, <n> blocks, <n> bytes; at B <n> instructions, <n> blocks, <n>
bytes``, the numbers as the run prints them, with or without commas. The test
reads the clause in any case, refuses it where a count at B is below the same
count at A, where the row is in the Rows claimed cell or is named nowhere before
the clause, and where the run is the change's own, the first `run <id>` of the
Raw runs cell.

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
(`docs/a8/design-514-large-form.md`, section 3.6), and at 1 MiB. A run with
no feature input builds with the script's fixed features, so it reads an
engine behind a feature only once it is the default, and a change wholly in
code that feature gates is narrowed to no target; an engine behind its flag is
recorded on these rows by the run of the next section, and judged on them at
the switch of the default.

`numbers/{add,mul,sqr,divrem}/{oracle,engine}/{32,64,128,256,512}` (#514) are
the number rows between the small rows' 16 bytes and 1 KiB: the sum, the
product, the square of two equal operands and the quotient of `2n` by `n`
bytes at 32, 64, 128, 256 and 512 bytes, the sizes most numbers a wallet or a
script meets ([benches/README.md](../benches/README.md), "The number rows").
They are read and judged as the rows above.

## The large sizes of an engine behind its flag

The counts read a number engine on the rows above: `numbers` and `numbers_mib`,
up to 1 MiB, the largest size a count holds in a job's time
(`docs/a8/design-514-large-form.md`, section 3.6). `numbers_large` stays out
of every hosted run: its rows take about 145 seconds a pass natively
(`benches/baseline.json`), against about 3 seconds for the six rows at 1 MiB
that alone took a hosted side 21 to 33 minutes, and a 16 MiB product passes
the 30 minutes a row's run under one tool may take.

An engine behind a feature is read with two inputs of `speed-stage1.yml`,
`base_features` and `head_features`: the features A (and A', its second count)
and B are built with beside the script's own (`wallet`), each side its own,
both empty by default, which is the build of every run before them. One
commit given to both sides, A with no feature and B with the engine's, counts
the engine as shipped against the engine behind its flag on the same tree:

`gh workflow run speed-stage1.yml --ref main -f base=<commit> -f head=<commit> -f benches='numbers; numbers_mib' -f head_features=<feature>`

The plan refuses a feature the manifest does not declare, and a narrowing it
would use with any feature named, as the narrowing reads which files the build
with `wallet` alone compiles; a run whose benches are named by hand uses no
narrowing, so `narrow` is then no refusal. A run whose two sides are built with different features
compares two builds, not a change: `stage1.json` names it `record_only`, with
the verdict `record` and each side's features; the summary and `verdict` print
`RECORD ONLY` with both sets, and the run's verdict is `RECORD ONLY`, green
("The run's verdict"). Its
rows are a record and decide no entry: no `KEEP`, `REVERT` or `DECLINE` cites
such a run. Its rows are written as figures measured beside the open entry
they bear on, in that entry's own file under `docs/speed-loop.d/` under its
heading `## Measured beside the entry` (the number engine's:
`docs/speed-loop.d/2026-12-03-514-number-share.md`). A run with the same
features on both sides (an engine's change behind its flag, A and B both
built with the flag) is read by the rule above like any other.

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
host. None of them fills a cell and none decides the entry. They stand in
that entry's own file under `docs/speed-loop.d/`, under its heading
`## Measured beside the entry`.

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

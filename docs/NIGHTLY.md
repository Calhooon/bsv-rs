# Nightly oracles

`.github/workflows/nightly.yml` carries the on-demand mutation check for
[bsv-rs #81](https://github.com/Calhooon/bsv-rs/issues/81) and the fuzz matrix
for [bsv-rs #82](https://github.com/Calhooon/bsv-rs/issues/82), part of
[the north-star programme](https://github.com/Calhooon/bsv-rs/issues/101).
Never on a push or a PR: the gate is `ci.yml`. It runs on demand only,
`workflow_dispatch` on the line to measure (`gh workflow run nightly.yml --ref
main`), never on a schedule: the decision of 2026-10-27 (the nightly runs
were a waste of resources) took the 03:00 UTC cron off both lines. Since cut 7
(decided on 2026-11-02: a fraction of the nightly in its place), a night is incremental: it mutates the files the reach
rule names since the last complete run and carries every other file's figure
with that run's id and sha; the complete run (`-f mode=complete`), as
decided on 2026-12-02, belongs to a release that moves the minor version (a
release with breaks), at most once or twice a month: it is dispatched on the
line's tip before any public step of that release, and its figures and
survivors are read into the release's record (`RELEASING.md` step 3 names the
dispatch). A complete run dispatched on a ref that is not `main` is refused by
the `source` job's opening step, its summary saying so, unless the dispatch sets
`-f allow_complete_on_branch=true`. It is not run before a patch of the stable line, not on a schedule
and not weekly, and it is no publish gate: this workflow is not callable, and
a tag's run does not call it. Until 2026-12-02 it was dispatched at each
prerelease pin and before each minor tag. The probe of a pull request's own
diff is unchanged. The rule, the record and the dispatch lines are
in "Incremental nights and the complete run (cut 7)" below. A push to a
protected branch runs `ci.yml`'s required set, nothing more (decided
on 2026-10-27), and only when it changes a file the caches are keyed on; a
scheduled run twice a day on `main` runs that set less `dependents`. Its
`ci-full-main` job dispatches `ci.yml` on `main`, so the line's whole test
matrix and `dependents` run at its tip (a pull request, a push and the
scheduled run run only the line's required set). It runs after the shards and the fuzz
targets, whatever their result, through the `bench` job it needs. Since the
0.9.0 release `main` is the only line, and the leg that dispatched `beta`'s run
first and waited for it (`ci-full-beta`, #682's folds) is removed (#1357). On
a Sunday night (`-f weekly=true`) the `bench` job dispatches `bench.yml` after
the shards and the fuzz targets (#683) and waits for that run (listed before
the dispatch, the bot's alone; `gh run watch` given up at 115 minutes with a
warning and no verdict, any other failed watch an error; a `failure`
conclusion fails the job, #682's third and fourth folds), and `ci-full-main`
needs it, so the order is the shards, the fuzz targets, the bench's run,
main's; on another night the bench is skipped and `ci-full-main` follows the
shards and the fuzz targets; until #683 the bench dispatched beside the
opening wave of shards, with no
`needs`. `tests/arch_nightly_cap.rs` reads a job that dispatches any
workflow as heavy, so a new one without its edge is refused by name.
`tests/arch_nightly_cap_rules_709.rs` (#709) reads four rules more from the
YAML: every workflow is read for a dispatch (`gh workflow run`, a
`gh api .../dispatches`) or a reusable call (`uses: ./.github/workflows/...`),
a call in the nightly a heavy job as a dispatch is, one outside it refused
unless its workflow starts by a hand act alone (`workflow_dispatch`, a push
of tags: `release.yml`'s calls on a version tag) or the record names it
(today the weekly run's dispatches of what a tag's run calls, not sequenced
with the nightly, a stated residual); every heavy job after the shards keeps
`!cancelled()` in its `if:`; every wait gives up at or under its job's
`timeout-minutes` minus five (the 115-minute budget and the 30 × 10 s poll
under 120); and every wait's `--workflow` names the file its job dispatched,
both directions since #713's fold (two dispatches with one listed refused,
`-w` read, a `WF=bench.yml` variable read through its one assignment).
`tests/arch_nightly_cap_watch_713.rs` adds the watch rule: every dispatch job
of the nightly with a job after it carries a `gh run watch` per dispatch
(today `bench`), each under `timeout "$budget"`, the
`budget` the one `$((N * 60 - SECONDS))` the give-up rule reads, so a watch
dropped, unbounded or bounded by a doubled budget is refused.
`ci.yml`'s two
matrices carry `max-parallel: 6` (decided at 10:0xZ 2026-11-03;
14 before it), so the seven dependents run six, then one, wherever they run; main's run, on main's file, still holds
up to 22 for a minute and a half at its start, the residual the next complete run
measures (`docs/lanes/ci-speed-7.md`, "The runner cap"). The other measurements
are workflows of their own, dispatched on the line and called by `release.yml`
before every tag: `bench.yml` (build and scoreboard; comparisons only on branch
dispatches), `msrv.yml`, `features.yml`, `machete.yml`, `docs.yml` (actionlint;
on a dispatch alone, never in a tag's call, also the doc suite on the fuzz job's
dated nightly, where rustdoc reads the error number of each `compile_fail`
block, #908, `tests/arch_ci_doc_error_numbers_908.rs`).
Documentation is a step of `ci.yml`'s required `checks` job on both lines
since the small gates were bundled (`docs/lanes/ci-speed-2.md`): it runs on
pull requests and pushes, with `cargo doc --no-deps --all-features` under
`RUSTDOCFLAGS: -Dwarnings`, then `cargo doc --no-deps --all-features
--document-private-items` under `-D warnings -D rustdoc::all -A
rustdoc::private_doc_tests` (#1337, pinned by `tests/arch_ci_lines.rs`). The constants
in `tests/arch_ci_pr_runs_the_required_set.rs` name that intended set.
**The pin (#629).** A run measures the commit it was dispatched on, never
the line's tip when its pin job dequeues. The `source` job pins
`inputs.commit` when the dispatch names one, else `github.sha`, the
dispatched ref's commit, which GitHub fixes when it creates the run;
`nightly_mutants.py pin` takes that sha as an argument, refuses one that is
not a full 40-hex sha or not on the dispatched line (`::error::the dispatch
names <sha>, which is not on main: refused (#629)`), and never reads the pin
from a ref. Every mutation shard, the score job and every fuzz job check out
that commit; each shard refuses a checkout at another one (`run --commit`),
and the score job refuses evidence of another commit and names the pin in
the scoreboard (`report --commit`, `Source commit: <sha>`). A run queued
behind another therefore measures the tree it was dispatched on, whatever
lands meanwhile: the 2026-11-01 run 41347058507, dispatched at `9640eaa7`,
dequeued after #613 landed and measured `42a74f1b` while its `head_sha` named
`9640eaa7`. To measure a given commit of the line:
`gh workflow run nightly.yml --ref main -f commit=<full sha>`. The workflow
has no schedule; were one restored, its `github.sha` is the default branch's
commit at the run's creation, so it would pin `main`, never `beta`.

**The entries (#663).** The equivalence entries live one file a measured
source, `.cargo/mutants.d/<source-stem>.toml`: the source's path under `src/`
less `.rs`, with `-` for `/` (`src/script/spend/push.rs` is
`script-spend-push.toml`), each file an `exclude_re` array of that source's
entries with the rule of each above it, and nothing else. An entry for a
source with no file yet adds the file; a source's last entry leaving removes
it. So two changes that state mutants of two sources edit two files and never
meet (until this form every such change appended to the one array of
`.cargo/mutants.toml`, as 15 of the 39 pull requests merged before the move
did, and a rebase could double or drop a row with no conflict). `.cargo/mutants.toml` keeps the rule of the list and
any setting of the tool other than `exclude_re`, and no entry.

cargo-mutants reads one file, so the entries are assembled for it:
`mutants_entries.py --assemble` writes `.cargo/mutants.toml`'s settings and
every entry to a scratch file and prints its path, and the tool is given it
by its own `--config`. The run does this itself (`nightly_mutants.py`'s
`with_config`, at each start of the tool: the listing, every pass, every
re-run; the commands `run.json` stores carry no scratch path, so the judge
compares the forms it compared before). By hand:

```
cargo mutants --config "$(python3 -B .github/scripts/mutants_entries.py --assemble)" \
    --file src/script/chunk.rs
```

A bare `cargo mutants` reads `.cargo/mutants.toml` alone, excludes nothing and
shows every stated mutant as a survivor. The assembled file gives the tool the
listing the one file gave it: at the move, `cargo mutants --list` under each was
the same 16,100 lines, byte for byte, with the same 108 entries.

The move re-measures nothing, but the change that made it also edits
`.github/scripts/nightly_mutants.py`, and the run now executes
`.github/scripts/mutants_entries.py` (a row of the reach rule's "everything"
since): the night after that change lands is planned as the complete run, every
one of the 163 measured files once, 59 shards and about 229 shard hours by the
plan's estimates. Dispatched at 01:00Z that is two waves of forty ending by
08:59Z, inside the 01:00Z to 09:00Z window; started in the incremental night's
07:00Z slot the opening wave is projected past the window, so the 59 shards run
at twenty, three waves, about 11.9 hours. That is the script's change, not the
entries' move.

An `exclude_re` entry names
one mutant by file, line, column and text; a line shift leaves it naming
nothing, so it excludes nothing, the equivalent mutant runs and survives,
and the file reads below its true figure (fifteen `script.rs` entries after
#639, three `merkle_path.rs` entries, #677, one `beef.rs` entry, #678). The
`source` job runs `.github/scripts/mutants_entries.py` before its plan: it
lists the mutants of every file the entries name (`cargo mutants --list
--file <file> --no-config`, nothing built, about six seconds for the seven
files) and refuses the run, before any shard, when an entry matches no listed
mutant or more than one (a line the tool lists twice, a source compiled
under two module paths, is one mutant), printing the entry and its re-point (`STALE entry
(no listed mutant): <entry>` then `re-point to <line>:<col>: <listed
mutant>`, or every candidate when none is unique). CI's `checks` job runs the
same check on every pull request, on a push that runs `ci.yml` and on the
scheduled run, so a change that shifts a line
under an entry re-points it in the same commit; `mutants_entries.py --fix`
rewrites each uniquely re-pointed entry and the `<line>:<col>` its comment
names, by hand, never in a workflow. The job builds cargo-mutants for it, so
its timeout is 20 minutes. A pull request that inherits a stale entry from
main (the line moved under a landing the PR did not make) stays blocked at
`checks` until the entry is re-pointed on main (`mutants_entries.py --fix`,
as #677 and #678 were) and the PR rebased; a red
`mutants-entries` on main's scheduled run (or a push run, where the push
changes a file the caches are keyed on) means a bypass landed a stale entry,
and that run is read by hand: no workflow or script reads it.
`--fix` rewrites the stale entry's own file and no other. The same check
refuses a fault of the folder's form: an entry in `.cargo/mutants.toml`
(`ENTRIES in`), an entry in another source's file (`WRONG FILE entry in <file>`, with the file it belongs
in), a file holding no entry (`EMPTY file`), a key other than `exclude_re` in
an entries file (`SETTING in`) and a path of the folder that is no
`<source-stem>.toml` (`STRAY path`).

An entries file may instead name each mutant by what it is (#1183), so a
landing that only moves lines leaves the file as it was: the key form, an
`[[entry]]` table each with `text` (the mutation text as listed), `line_sha`
(the first sixteen hex digits of the SHA-256 of the trimmed source line the
mutant sits on) and, only where the same text sits on lines of the same text
more than once in the source, `nth` and `of` (which of how many, in the order
of line and column). `--assemble` resolves each key against the listing into
the exact pattern of today's form, so the tool is given one exact pattern an
entry either way. The check refuses a key that resolves to no mutant (`UNRESOLVED
key`: the line changed, which a position never refused, or the mutant is gone),
one that resolves to several with no `nth` (`AMBIGUOUS key`), an `of` that is
not the count found (`COUNT of key`), two keys of one mutant (`DUPLICATE key`)
and a file of both forms (`MIXED forms`). `mutants_entries.py --rekey <file>...`
writes a file in the key form and `--positions <file>...` writes it back, each
only when every entry of the file names one listed mutant. A tree read from git
has no listing, so `assembled_at` stops on a key-form file with its name: no
file takes the key form until the reach rule compares the keys of its two
commits, not their positions.

GitHub requires the workflow on the default branch (`main`) to enable manual
dispatch, so the file lives on both lines, ported by `git cherry-pick -x`.
See [manual dispatch](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch).

Permissions are scoped per job: every job has `contents: read`; only the fuzz
job, which files its crashes as issues, adds `issues: write`.

## What runs

`cargo-mutants` 27.1.0 is built from crates.io source with `cargo install
--version 27.1.0 --locked`. Every action is pinned to a commit with its version
beside it, following `ci.yml`. The mutation jobs' token has only `contents: read`.

The shards are the plan's (cut 7, below). Since the six-hour finding of run
46809018009 a complete run's count for each surface is derived from the measured
minutes in the tree (`derived_shards`, the section "A complete run's shards from
measured minutes" below): fifty-nine on the minutes of the complete run of
2026-12-02 (run 46886154726, "The BEEF surface's shards from that run's own
minutes" below), twenty-four script, eleven BEEF, two Merkle, four wire, fourteen
substrates and four identity; fifty-seven on the figures before that run, with every
split file in its surface (#705, "Every file of a surface is measured" below),
eighteen script, six BEEF, one Merkle, seven wire, seventeen substrates and eight
identity; forty-seven before the split files came in (three BEEF, one identity).
Before it a complete run was twenty-six, nine
script, four BEEF, one Merkle, three wire, eight substrates and one identity
since #705's fold (`SLOPE_RAISED`: the BEEF surface's set had grown to 254
targets, so the slope estimated its three shards at the job's 360 minutes each
and the estimate's own test refused the run, four bringing them to 270, 272 at
256 targets; the script surface's had grown to 261, its eight shards 359
minutes each, one under the job's 360, nine bringing them to 319; the method
re-run over every surface's set as it is would give thirty-six, a cost not
taken here); twenty-four, with eight script and three BEEF, since #907 line 4 (twenty-three, without
the identity shard, since #703's
second fold; twenty before it: eleven, three, one, two and three until #685), at
the plan's figure by window (below; at six, the runner cap decided
at 10:0xZ 2026-11-03 until #791, five waves, 6, 6, 6, 6 and 2 since #705's fold (four, 6, 6, 6 and 6, before it; 6, 6, 6 and 5 before the identity shard); the twenty of the
fixed lists replayed at about 3h07m from run 41579707627's shard times,
`docs/lanes/ci-speed-7.md`; at fourteen, two waves, 14 and 12 (14 and 10 before #705's fold, 14 and 9 before the identity shard), the second the
tail at six when it is projected past 09:00Z, below; at forty since 2026-12-02,
two waves, 40 and 19, the tail at twenty); a night is as many as its
files' estimated minutes need, at the same figure.

**The heavy-run cap by window (#791).** Decided on 2026-11-04
17:1xZ, amending the balance rule of 2026-10-26 and the
runner cap of six: a heavy hosted run (a complete mutation run, a nightly)
takes up to fourteen of the account's twenty slots inside its own window
when no other heavy run of the account is scheduled in that window, six
otherwise. **Since 2026-12-02 the account has sixty hosted slots**, and the
figures are, as decided that day: a heavy run takes at most forty and always
leaves twenty for the pull requests of every repository of the account: forty
inside this crate's window, twenty inside another repository's window and by
day, the dispatch input's bound 1 to 40 (`ACCOUNT_SLOTS`, `RESERVED_SLOTS`,
`WINDOW_PARALLEL`, `SHARED_PARALLEL` and `PARALLEL_BOUNDS` in the script;
`tests/arch_nightly_cap.rs` refuses a figure above them). Where the text below
quotes fourteen, six and twenty, it quotes the rule as it was worded for twenty
slots; the table's figures are today's. The plan (`nightly_mutants.py plan`, `heavy_max_parallel`) reads
the plan step's UTC clock (minutes after the dispatch) against the
windows table, kept as data in
the script (`HEAVY_WINDOWS`, one row per window with its holder and source, so
a later decision edits a row):

| Window (UTC) | Held by | Figure here |
| --- | --- | ---: |
| 01:00Z to 09:00Z | bsv-rs: the complete run's 01:00Z slot, the incremental night's 07:00Z and the pin-chain dispatches | 40 |
| 17:00Z to 20:00Z (the table of 2026-11-04 18:0xZ, superseding the one-hour entries of 2026-11-03) | a wallet CLI's night | 20 |
| 20:00Z to 01:00Z (the same table; a window past midnight wraps) | the toolbox's night | 20 |
| 09:00Z to 17:00Z (the same table: outside every window) | the day, every repository's PR CI | 20 |
| any other hour | none | 20 |

None runs at forty while another heavy run's window holds the hour. The
dispatch input `heavy_max_parallel` (an integer from 1 to 40; empty by
default) overrides the window for one run; forty-one would leave nineteen of
the sixty, and is refused. The plan writes the figure as
`max_parallel` and why as `max_parallel_reason` (the window matched, "outside
every window", or the dispatch input) into `plan.json` and the step's
outputs.

**The tail (#791's fold).** Decided on 2026-11-04 18:0xZ: a run
overrunning its window drops to six for the waves after the window's end: the
plan's shard estimates project each wave's end at dispatch, the waves projected
inside 01:00Z to 09:00Z run at fourteen and those past it at six, so a complete
run dispatched by about 04:00Z runs whole at fourteen and a late one tails at six
into the day's PR CI; never fourteen into the CLI's window. Inside this crate's
window the plan (`split_tail`) cuts the matrix, in the order it runs, into waves
of the window's figure, each starting when the previous one's longest shard
ends, and projects each wave's end from the plan's clock. A complete run's shard
minutes are the last complete record's in the tree (`shards[].job_minutes` of the
newest `docs/census/mutants-*.json` with shards; a shard's minutes do not move
with the figure, only the waves do; a shard the record does not name reads as
its surface's longest there); an incremental night's are the plan's own
estimates (its shards are not the complete run's). The shards whose wave ends at
or before 09:00Z are the `mutants` job's matrix at the window's figure; the rest
are the tail, the `mutants-tail` job (the same steps and artifact names, pinned
byte for byte; `needs: [source, mutants]`, `!cancelled()`, skipped on an empty
tail) at `max_parallel_tail`, the shared figure (twenty; six until 2026-12-02). A run whose opening wave already ends past
09:00Z runs whole at the shared figure with no tail; outside the window there is no tail. The
dispatch input sets the window's waves only; the tail stays the shared figure (outside the
window it is the whole run's figure, as before the fold), and an input under the
shared figure holds the tail, such a late run and the fuzz stage too, so a run never
takes more slots than it was given. `plan.json` keeps
`matrix` (every shard, the score's planned set) and adds `matrix_window`,
`matrix_tail`, `shards_tail`, `max_parallel_tail` and `max_parallel_fuzz`; the
step's `matrix` output is the window's waves and `matrix_tail` the tail;
`max_parallel_reason` names the waves' projected ends and the split. On the
2026-11-04 record (the two waves' longest shards 212.8 and 244.8 minutes, script
0/8 and wire 2/3) a complete run runs whole at fourteen when dispatched by
01:22Z; at 03:00Z its waves end at 06:32Z and 10:37Z, so 14 shards run at
fourteen and the 11 after them (the three wire shards and the eight substrates
shards; 9 before #705's fold, wire 2/3 and the eight substrates) are the tail; at 07:00Z the opening wave ends at 10:32Z and the whole run is at six
(the figures of fourteen and six; at forty that record's 25 shards are one wave, whole in the window when dispatched by 04:55Z). The
word's "by about 04:00Z" reads a shorter run than the record measures. The waves
are a bound: GitHub starts a queued shard as soon as any slot frees, so the
window's job ends no later than its projection. The mutant shards read
`max_parallel` and `max_parallel_tail`, the fuzz targets `max_parallel_fuzz` (the
window's figure, the tail's after a tail, which ends past the window; a literal 6 until
#791); the fuzz stage and the score job need both shard jobs. The
night's record names both in its run entry and a complete run's record in its
producing-run section ("23 shards at 14 at a time, at 07:00Z, inside this
crate's window"). The figure is set by loop four's #675.
`tests/arch_nightly_cap.rs` refuses a literal or another matrix's reading on
any of the three matrices, the line removed, the window's figure above 14, the
shared one above 6, the input's bound above 20, the tail's figure other than the
shared six, the split gone, and the tail's steps other than the window's job's.
GitHub's own waits are named as GitHub's in the record, never
absorbed as this crate's (`mutants_record.py write --github-wait <text>`, a
line each): an image change, an incident, a hosted-runner queue; on
2026-11-04 the move of `macos-latest` to the macos-26-arm64 image (run
41861794622; the step that assumed the cargo home was this crate's, fixed by
#789) and the hosted macOS arm64 queue of 16:49Z to 17:2xZ ("The job was not
acquired by Runner of type hosted even after multiple attempts"; GitHub's
notice: "Due to capacity constraints, jobs targeting macOS arm64 runners may
experience longer queue times") were GitHub's.
Each shard uses one mutation worker, its own `CARGO_TARGET_DIR`, a test timeout
of three times its baseline's test time, never under 120 seconds (300 for BEEF;
`MINIMUM_TEST_TIMEOUT`'s floors, the fixed timeouts until #685), and a 300-second
build timeout per mutant. A mutant that times out in the shard's pass is re-run
once, alone, inside the same `run` (#781, decided on 2026-11-04
15:2xZ): the shard's command without its sharding, the mutant's exact name as an
anchored `--re` (escaped as Rust's `regex::escape` escapes) and a one-line
`--in-diff` of its start line, the text unchanged (cargo-mutants 27.1.0 lists
every `StructField` mutant of the files whatever `--re` and `--exclude-re` say,
nine at `8264a95d`; the line leaves them out and the name leaves out the line's
other mutants), the baseline run again so its timeout is derived from the shard
as it is then (the base re-timed), the same limits, `--jobs 1`, and its own
`--output`, `rerun/<n>/`. The re-run's outcome is the mutant's: caught or missed
replaces the pass's timeout; a second timeout stays one. `run.json` carries the
mark (`timeout_rerun: 1`) and each re-run (the mutant, both passes' outcomes,
seconds and logs, the test each log names, the command, the method). A job is limited to
six hours. A failed baseline, interrupted job or missing shard fails the score
check. These limits bound work; they never turn an unfinished run into a score.

**A survivor is confirmed in two stages (#705).** A kill ends at the earliest
failing test binary, and cargo runs a shard's binaries in its own order, so a
mutant of a file whose own tests sit late in that order waited behind every
other binary of its module that cargo runs ahead of them: the kills carried 80
percent of the complete run's mutant minutes (3,496 of 4,369, run 41753882105).
Since #705 a shard runs in two stages. Stage one is `--lib` and each file's
reaching rows: the binaries of the file's direct set (and its surface's
`SURFACE_TESTS`) whose row (`tests/rows/<stem>.md`) names the file's path or file name,
or whose source names one of the file's own items (a top-level `pub` item, or
the file's module name) in a `bsv_rs::` path or a `bsv_rs::...::{...}` group
(`stage_one`, the plan's `stage_one` member; 0 to 227 binaries a file at
`5d26f6c6`, median 0, so most files' stage one is `--lib` alone). In a probe
(#1780), a file that no binary reaches this way also counts as its own items
the types its top-level `impl` blocks are for, wherever the type is declared:
`src/transaction/beef_stream/stream_error.rs`, the `Display` and conversions of
a `StreamError` declared beside it, reached no binary and now reaches the 7
that name `StreamError`. A file of the probe's `rest` is read the same way
(`rest_refusal`): on `main`'s tree at `a2a7bcefc` 36 `rest` files ran `--lib`
alone, 22 of them of `impl` blocks and no `pub` item, and each now runs 2 to 21
rows; a crate-root file of `impl` blocks, whose set is the binaries naming it,
is measured by the binaries naming its type where it was refused. A night's and
a complete run's sets are unchanged. The shard's
mutants are grouped by their file's stage-one set, one pass a group (`stage/1/<n>/`;
at most 25 on a script shard, 4 BEEF, 2 Merkle, 8 wire and 10 substrates, the
distinct sets of each surface at `5d26f6c6`). Stage two runs only when stage
one leaves survivors: one pass over them alone with the shard's whole set,
the one-pass command's (`stage/2/0/`). So a kill in stage one is a kill by a
binary of the shard's set, a survivor is a survivor of the whole set as before,
and the oracle's reach is whole; a mutant either stage times out goes to #781's
lone re-run on the shard's whole command, as before. A stage-one kill can be a
mutant the one pass read as unviable (a binary outside stage one that the
mutant does not let build) or as a timeout (a binary outside its reaching rows
that it hangs), so a file's score can rise above its one-pass score; its
survivors cannot change. A mutant stage one reads as unviable is final: stage
one builds a subset of the whole set's targets. Each pass names its
mutants by anchored `--re` and their lines by `--in-diff` (`lines.diff`, one
hunk a line), runs with its own baseline (a red baseline fails the shard; the
test timeout three times its own baseline's, at least the surface's floor) and
runs `--in-place` in the checkout, so every pass of the shard builds in one
tree (`--in-place` conflicts with `--jobs`; in place is one mutant at a time).
`run.json` carries the mark (`confirmation: 2`), each file's stage-one set and
each pass (its stage, files, binaries, mutants, command and exit code); the
score's judge refuses a stage-one binary outside the shard's set, a mutant in
no stage-one pass or in two, survivors without stage two, a stage two on other
mutants than stage one's survivors or on less than the whole set, a pass that
tested fewer mutants than it was given or whose baseline failed, a pass whose
command is not the one its record derives (its mutants, binaries, the
surface's features and limits, the shard's skips), a lone re-run on less than
the shard's whole set, and shards of one night under both rules; another shard's mutant a pass meets on one of its
lines (a `StructField` mutant `--re` does not filter) is left out. The score
names the stage of every kill (`stage_kills`, each file's `caught_by_stage`:
one, two or the lone re-run; a re-run's kill names the stage that timed out,
`timed_out_in`) and the summary's line counts them. `--stages 1`
keeps the one pass, judged as before (a stated field deletion stays a
candidate there, below). The cost of the stages is a baseline a
pass (`--lib` and its rows) where the one pass had one baseline, and a mutant
stage one does not catch is built and runs `--lib` twice; the saving, every
kill stage one makes, is mostly the test targets a kill no longer builds
(stage one builds `--lib` and its rows alone). Both are measured by the next
complete run, whose record
reads the stages: `mutants_record.py` reads each staged shard through the
judge's own reader, so a survivor is one of the whole set as in one pass; a
mutant's kill is named by its stage, a shard's mutants minutes are its passes'
sum, a mutant's minutes stand under its verdict's heading whichever pass spent
them, and the record carries `confirmation`, `stage_kills` and the kills by
stage, held to the scoreboard's. Rows
carried from earlier nights were judged in one pass, so a night's table can
mix the two rules' figures.

**A stated field deletion is no candidate (#705).** cargo-mutants 27.1.0 applies
the assembled configuration's `exclude_re` to every kind of mutant but one: a field
deleted from a struct expression (`delete field <name> from struct <type>
expression in <function>`, the tool's `StructField`) is listed and run whatever
an entry says, as it is whatever `--re` says (above). The measuring run of
2026-12-03 (run 47105249331 at `83b68c4e`) showed it: three such mutants of
`src/identity/client.rs` (`404:21`, `405:21`, `406:21` at that commit, `447:21`
to `449:21` since 0.9.0 and `130:21` to `132:21` since #1187's split, each a field written `None` beside
`..Default::default()`), stated equivalent the day before by
three entries that name them letter for letter, ran in both stages and were
counted as the file's three survivors (80 of 83, 96.39 percent). So the shard
applies the entries to that kind itself: after its listing, `run` takes out of
`candidates.json` every `StructField` mutant whose name, as the tool prints it,
an `exclude_re` entry matches (`stated_apart`), and writes their names into
`run.json` as `stated`. No stage is given them, and the judge counts a shard's
candidates alone, so a stated field deletion is neither a survivor nor a kill,
as a stated mutant of any other kind already is. A stage whose lines reach
one (a candidate on the same line) may still run it; its outcome is left out
by name, as another shard's mutant is. This holds for the two stages, whose
passes name their mutants and lines. The one pass of `--stages 1`, which
`nightly.yml` does not run, names no mutant, so the tool runs a stated field
deletion there all the same and writes its outcome beside the others: under
one pass `run` takes nothing out, the mutant stays a candidate the judge counts
(a survivor, as before #705), `run.json` names it as `stated_run` and the
shard's log says so (a one-pass shard of the tree that holds `447:21`, run
before and after: taken out, the judge refused the shard, `candidate/result
mismatch (1 planned, 2 tested)`; kept, it counts one caught and one missed).
Nothing else is taken out:
a mutant of another kind that an entry names and the tool lists all the same
stays a candidate. An entry whose line has shifted matches no name and its
mutant comes back as a survivor, the safe failure `.cargo/mutants.toml` describes;
an entry Python's `re` cannot read stops the shard. `mutants_entries.py` lists
without the configuration, so it holds such an entry to its one listed mutant
as it holds any other.

**A probe of the stages (#705).** The dispatch input `probe_file` (empty by
default) names one measured file: the plan's mode is `probe`, the file alone,
the reach rule and the record unread and the lockfile resolved in the pin job.
The plan counts the file's mutants by the shard's own command with `--list`
alone, nothing built, and cuts them into shards as a probe of a diff's are (each
shard's stage one inside half its job by the worst recorded stage-one costs,
`probe_count`, #1183; a file of no mutant no shard,
the score green and saying so); the score job judges the shards as a night's,
names red every shard of the plan that did not run to its end, as a probe of a
diff's (below), reads the floors where the measured commit holds them (below,
"The floors at an older commit"), and writes no `mutation-record`, so no night carries from a
probe; the fuzz
stage and the full-set dispatch on `main` skip (`tests/arch_nightly_cap.rs`
pins the input and the two conditions). A probe is the smallest run that
shows a staged shard on a hosted runner: its shard's log names each stage's
pass, its artifact holds `stage/1/<n>/` and `stage/2/0/`, the summary's line
counts the kills by stage, and `mutants_record.py fetch` and `write --previous`
read it as a complete run's shard.

**A probe of a diff (#705).** The dispatch input `probe_base` (empty by
default; a ref or a sha as the runner's checkout names it, `origin/main` for a
pull request into `main`; a bare branch name resolves to nothing there)
measures only the mutants on the lines the probed commit adds or changes
against its merge base with the base. Renames are not followed
(`--no-renames`): a renamed file, and code moved between or inside files, is
read as added, so every mutant in it is listed whatever its text. The pin job
reads the diff of `src/` before anything is installed (`nightly_mutants.py
probe-diff`), after the plan's refusals of the dispatch (`probe_file` and
`probe_base` together, `probe_base` with the complete mode, a base that names
no commit); a diff that adds or changes no line of a file a probe measures
says so in the summary and skips every later step and job, so the run ends
green there with nothing built. So does a diff whose every changed line under
`src/`, added or deleted, is inside a test-only item (#514, `test_only_lines`): a
`#[cfg(test)]` or `#[cfg(all(test, ...))]` attribute, the comments and
attributes right above it, and the one item it stands on to that item's own
end (`item_end`: a statement's `;`, the `,` of a field or an arm, the closing
`}` of a module, a function or a block); its line says
`no line outside a test-only item`. Each side is read with its own test-only
items taken out, the merge base's text for what the diff deletes and the
commit's for what it adds, and the diff is test-only where the lines left are
the same on both (`shipped_lines`). So two shapes are not test-only and are
measured as before, every file of the diff: a line deleted outside a
test-only item, the attribute alone among them (its item then ships); and the
code that follows a test-only field, arm or statement, which that attribute
does not cover. An item whose end the reading cannot tell (a last field or
arm with no comma, code after the closing brace on its line, a source that
ends inside a string) is no test-only item: a probe too many costs minutes, a
probe skipped costs the gate. One changed line outside them and the diff
is measured as before, every file of it. The diff
`c0616b3872..51f6918d5a59` (four `#[cfg(test)]` made
`#[cfg(all(test, feature = "wallet"))]`, and two doc lines above two of them)
had been planned 5 `rest` mutants, the replacements of the two functions
whose test-only statements it changed; it plans none. Otherwise the plan (`--probe-base`, mode `probe`) writes
the diff beside `plan.json` with its digest and counts each surface's mutants
on it (and the `rest` surface's, below) by the shard's own command with
`--in-diff` and `--list` alone, nothing built (about two seconds a surface),
then gives each surface as few round-robin shards as end each one's stage one
within half its job, by the worst recorded stage-one costs (`probe_count`,
`probe_stage_one_seconds`, #1183), and none to a surface the diff gives no
mutant. A shard's stage one is charged its listings, one baseline for each of
its distinct stage-one sets, every mutant at the worst recorded mean of a
shard's stage-one mutants, and the recorded worst share of timeouts (2 of 18)
at the timeout's cost (`PROBE_RECORDED_SECONDS`, `PROBE_TIMEOUT_SHARE`; a
surface with no record of a cost takes the dearest recorded among the surfaces
whose tests run at its own opt-level, and the dearest of all where none of
them records it). The plan reads
each surface's listing for it (`probe_slots`): shard `i` of `n` holds the
listing's positions `i`, `i + n`, ..., so a shard's sets are counted, not
assumed.

**A probe's shard runs one stage-one set (#514).** Where a surface's mutants
on the diff span two stage-one sets or more, the plan gives each set's mutants
round-robin shards of their own, as many as `probe_count` gives that set
alone, the sets in the order the listing first names them, and writes each
listed mutant's shard beside the listing's names (`probe_shard_of`,
`probe_assignment`); a shard then runs one pass and one baseline (a second
only for a mutant the tool lists twice). It does so only where that runs fewer
stage-one passes in all than the surface's round-robin shards would, so a diff
whose mutants fit one shard is one job, as before. The shard lists the
surface's whole listing, refuses it unless it names the plan's mutants in the
plan's order, and takes the ones the plan gave it (`assigned_candidates`); its
command, its files and its record are the surface's, as every other shard's. A
cut by the runner bound keeps an assigned surface's leading shards, the sets
the listing names first, and names every mutant it leaves out by the plan's
shards. Why: runs 50440739541 and 50457975173, the probes of #1763's head
(`0033fc4e29`), planned `rest`'s 56 mutants (`bignum_arith.rs` 9,
`sighash.rs` 16, `dispatch.rs` 31, each file its own set) in 7 round-robin
shards of 8, and every shard ran three passes, each beginning with a baseline
of the whole `--lib` at opt-level 0: 151 to 398 seconds of tests a baseline,
and a shard's mean mutant 147 to 300 seconds (each pass's `outcomes.json`),
where the plan charged 171 and 73. Two shards of each run reached the 50-minute stop in their third
pass and left 3 mutants (50457975173) and 1 (50440739541) not judged. The
`rest` row of `PROBE_RECORDED_SECONDS` is those runs' worst since: a shard's
mean mutant 300 seconds and its dearest 303 (50457975173's `rest` 4/7), a
shard's mean baseline 355 (50457975173's `rest` 1/7); the number surface's
timeout is 188 (50457975173's `numbers` 1/5, 68 seconds to build and 120 to
its limit), past the 131 of run 49717096033. The same diff plans `rest` in 20
shards of at most 3, one pass each, its stage one 23 minutes at most by those
figures (the number surface's 5 shards, 25), inside half the job and 25
minutes before the stop; at the worst shard's seconds the 7 shards of 8 and
three passes would take 59 minutes of stage one each. A surface with no record of a cost
is not charged `rest`'s row, whose `--lib` is the whole crate's while every
surface's shard skips the unit tests of the modules outside its root
(`test_skips`), the number engine's sweeps among them: it takes the dearest at
its level among the surfaces' rows and `PROBE_UNRECORDED_SECONDS`, the `rest`
figures of 2026-12-09 (73, 171, 150, 314, 623, 565), as it did. A large
`rest` diff costs what was measured: the three probes of 2026-12-09 replayed plan their
`rest` mutants (134 over four sets, 378 over five) in 46 and 127 shards.

**The number surface's tests run at opt-level 1 (#1183).** A shard of the
number surface gives cargo `CARGO_PROFILE_TEST_OPT_LEVEL=1` in its own
environment (`SURFACE_BUILD_ENVIRONMENT`, set where `run` builds the shard's
environment, never in the probed head's `Cargo.toml`), in every mode: a probe of
a diff or of a file, the night's incremental pass and the complete run read one
table of costs a surface, so one level a surface. What it changes is the
seconds: the surface's cost is its unit tests, which at opt-level 0 ran
118 to 224 seconds a pass on run 49652527968's runners, so a mutant that hangs
waited three of them (546 s) before its timeout, and four of that run's six
shards reached their stop with 26 mutants unjudged and 12 timeouts not re-run.
On one host the same tests took 149 s at opt-level 0 and 15 s at 1, a
mutant's rebuild 5 to 14 s and 15 to 56 s, the crate's first build 71 s and
166 s. What it does not change is a verdict: the variable moves the
optimisation alone, the test profile keeps its debug assertions and overflow
checks at any level (cargo passes `-C debug-assertions=on` beside
`-C opt-level=1`, and rustc's overflow checks follow the debug assertions where
no flag names them), and no test the surface runs reads the level or a
wall clock (the number engine's timings, the `sweep_514_*` tests, are ignored).
Planted by hand alone on run 49652527968's head, its three missed mutants and
five of its caught ones gave the same verdict at both levels, and one of its
hangs timed out at both (446 s at 0, 120 s at 1). Each shard's `run.json`
says its level (`test_opt_level`, and the variable in `build_environment`); the
score refuses one surface's shards at two levels, and `join` refuses two runs
whose tests ran one surface at two, so no score or verdict of one level is
joined with another's. A measure kept beside the script (`probe_minutes/`) is
read only at the level the surface's shards run at today (`probe_measures`; a
measure with no level is 0), so no measure of one level is averaged with
another's, and the plan names each measure it leaves out, with its run. The
surface's row of `PROBE_RECORDED_SECONDS` is one level's figures, measured at
opt-level 1 on hosted runners in run 49717096033, as its comment says: 11
shards, each ended, all 105 mutants of the diff judged, 7.6 to 14.7 minutes
a job and 19.5 minutes of wall clock, where run 49652527968 at opt-level 0
took 38.9 to 51.9 minutes a job and left 26 unjudged. Each figure is the
measured seconds rounded up to a whole second (`stage_one` 61 s, `baseline`
201, `pass` 91, `timeout` 131, `whole_baseline` 24, `survivor` 24); the
timeout is 188 since run 50457975173 (#514, above). At 131 they planned
that diff in 6 shards of at most 18, budgeted 147 of the default 720
runner-minutes. No other surface is charged a figure of this row: a figure
measured at one level is no charge of a surface whose tests run at another.

**A probe's shard judges every mutant in stage one first (#1183).** It runs its
stage-one passes whole and writes `run.json` (`stage_one_done`) before any
confirmation starts, so a shard that stops later loses no stage-one verdict.
Its confirmations then take the time left before its own stop. A mutant that
timed out in stage one is re-run once alone in its own stage-one set (the
stage's command for that mutant alone, `STAGE_ONE_RERUN_METHOD`), started only
where the most it can take fits by its own pass's baseline (`rerun_fits`,
`measured_rerun_seconds`: twice the pass's baseline build and tests, twice the
mutant's own build, then its tests to their limit, the surface's floor or three
times twice the baseline's tests); a kill there is a kill, a second timeout a
timeout row, and a miss a survivor of stage one. Then stage two runs on as many
survivors as fit (`stage_two_fits`: the whole set's baseline, then each
survivor, at the worst recorded), and each stage-two timeout's lone re-run on
the whole set only where the most it can take fits (`probe_rerun_seconds`, the
recorded worst, as before: it builds a copied tree its in-place pass did not
time). A mutant is
re-run once: one re-run in its own set that then times out in stage two is
`TIMEOUT, NOT RE-RUN`. These re-runs come before stage two, so the time one
takes is time stage two does not have: a re-run that runs to its bound can
leave a survivor `SURVIVED STAGE ONE, NOT CONFIRMED` that the order before would
have confirmed. The judge reads a miss in a mutant's own set as a survivor of
stage one only where stage one timed that mutant out; a re-run record that
claims a miss for a mutant stage one caught, missed or found unviable is broken
evidence, refused as a lone re-run of a mutant its pass did not time out, and
the probe is red. A confirmation that does not fit is not run, and one the
stop reaches is stopped; neither takes back a stage-one verdict. The score
names three fates apart: `MISSED`, a survivor stage two also left alive (or a
timeout its lone re-run left alive), the only one counted under missed;
`SURVIVED STAGE ONE, NOT CONFIRMED`, a survivor stage two did not run on (a
candidate: its reaching rows did not catch it); and `TIMEOUT, NOT RE-RUN`. The
probe is red while a survivor is not confirmed or a timeout not re-run, each
named, and a probe of a diff is red on a `MISSED` mutant too
(`<n> mutants MISSED (confirmed)`): a test that catches it, or an entry of
`.cargo/mutants.d/` that states it equivalent, ends that. Until run 48743024809
(2026-12-11, a pull request's diff of 102 mutants: one confirmed missed mutant,
the conclusion success) a missed mutant was listed for a reader and failed
nothing. A probe of a file still judges its missed mutants by the file's floor,
and a night's rule is unchanged: the floor of each file it measures. A floor is
a figure of all a file's mutants, so a probe of a file runs whole: `probe_shards`
with `probe_file` is refused at the input (and a plan that names a part of a
file's shards all the same is red in the score), and a probe of a file its bound
cut judges no floor and is red on what the bound left out. A
survivor an unfinished shard did not confirm is never counted as missed. The totals line
says the mutants judged at stage one, missed (confirmed), not confirmed,
timeouts not re-run and not judged.

**A file nearly every test reaches (#1639).** When a probed file's reaching
rows number more than 21 (`PROBE_STAGE_ONE_ROWS_MOST`), stage one runs the
library's unit tests (`--lib`) and the rows that name the file, and of those
at most 21: where more name it, the first 21 by their binaries' names in byte
order. Where no row names it (#1780), stage one runs `--lib` and the 21
reaching rows whose sources write the file's names (its own items, the types
of its `impl` blocks among them) most often, each counted as a whole word, a
tie broken by the binary's name in byte order (`most_naming`). Either way the
set is the same on every run of one tree, and no capped stage one holds more
than `--lib` and 21 rows, for any file. Run 50593690890 (#1780) cut the 49
rows reaching `src/transaction/beef_stream/verdict.rs` to none and left the
mutant of `Verdict::is_decline` that `beef_stream_memory_bound_91` kills not
confirmed when the shard's stop reached its stage two; by this count that
binary is the second of the 49, and one pass of `--lib` and the 21 took 144
to 158 seconds on the tree of 7c8706ef50, `--lib` alone about 110. Of the
rules weighed on that case, the rows naming the mutated item hold a killer
of the `Display` of `StreamError` only because one test writes the word
`fmt`, and would need a set for each mutant where stage one keeps one for
each file; the 21 binaries holding the fewest tests leave the killer of
`Verdict::is_decline` out. Every mutant stage one does not catch
still runs against the shard's whole set in stage two before it is called
missed, so a row left out of stage one can only move a catch from stage one to
stage two. `caught` still means a test failed on the mutant, and `missed` still
means it survived every row that reaches the file. The plan says each capped
file and its rows before and after (`stage_one_capped`); a night's and a
complete run's sets are never capped. Run
49318443917 (the diff of `src/primitives/encoding.rs`, 16 mutants) judged none:
its stage one ran `--lib` and 303 rows a mutant, the unmutated baseline alone
took 9 to 12 minutes of the 50-minute stop, and `--lib` alone catches each of
three of the 16 in about 22 seconds. No row names that file, so its capped
stage one was `--lib` alone until #1780, and is now `--lib` and the 21 rows
writing its names most often. A surface holding a capped file is charged no less
than `rest`'s stage-one figures of 2026-12-09 (`probe_seconds`,
`PROBE_UNRECORDED_SECONDS` since #514 refreshed `rest`'s own row): 171 seconds a
pass's baseline, 73 a mutant, 314 a timeout. Those figures and the bound live
in `nightly_mutants.py` (`PROBE_UNRECORDED_SECONDS`, `PROBE_STAGE_ONE_ROWS_MOST`),
drawn from `.github/scripts/fixtures/nightly_mutants/probe_replay.json`, the
three probes of 2026-12-09, not from `docs/census/`. Every `rest` mutant those
probes timed sits in a file whose stage one holds at most 21 rows on the tree
of bd3a3d4a (`src/primitives/bignum.rs`), and a capped stage one holds no
more, so it is charged by figures measured on stage ones no smaller than it.
No figure a row is recorded, which is why the set is bounded and the charge
does not grow with it. Nothing re-measures them on its own: a
capped probe's shard artifacts hold each pass's `outcomes.json`, with its
baseline's and each mutant's build and test seconds, and a new figure is those
read into the fixture as the three runs were.

**A pass the stop reaches keeps its verdicts (#1639).** The tool writes a
pass's `outcomes.json` first when the pass's unmutated baseline ends, rewrites
it after each mutant it finishes and writes nothing for the one it is
interrupted in (27.1.0, `lab.rs`, `output.rs` and `cargo.rs`). A pass the stop
reaches inside its baseline therefore leaves no file, and is read as any pass
whose file is missing (below): the shard prints the pass and the file and its
job fails, and every mutant of the pass is named. A probe's pass
the shard's stop reaches is recorded `stopped`: the verdicts it wrote are read
and counted, in stage one and in stage two alike, and the score refuses a
`stopped` pass in a record that is no probe's. A stopped pass's file is read
only when it reads whole (`pass_record`): one JSON object whose `outcomes`
is a list of entries, each the baseline's or a named mutant's with its
summary. A file that is missing, empty, cut in its writing or of any other
shape holds no verdict: no part of it is counted, every mutant of that pass
stays as it stood before the pass (`NOT JUDGED` in stage one, `SURVIVED STAGE
ONE, NOT CONFIRMED` in stage two), and the file is not kept in the shard's
artifact. A stage-one survivor of a
stopped shard is `SURVIVED STAGE ONE, NOT CONFIRMED`, each mutant without a
verdict is `NOT JUDGED` by name, and the probe stays red while any is.

**A pass whose file cannot be read is never an empty pass (#1639).** One
function of the script (`pass_record`) reads a pass's record file: its
`outcomes.json`, stopped or not, in a probe and in the nightly's runs, in the
shard, in the score and in `timing`, and the tool's lists of names beside it.
It answers the whole content, or `Unread`, a value that carries the pass and
the file and holds nothing; every caller says what it does with that answer.
A test of the script's own source (`OneReaderOfAPassSRecord1639`) lists every
other function that reads a file or parses JSON, with what it reads and how
many such calls it holds, so a new reader cannot pass by the one function.

A reader of a verdict gives none for such a pass, and it is an error that
names the pass and the file. The shard prints it and its job fails, whether
the pass had ended or the stop had reached it, in stage one and in stage two:
the script ends on a code other than 0, 2 and 3, the three the run step lets
pass. The score is red. The pass's mutants stay as they stood before it, each
by name and counted: `NOT JUDGED` in stage one, `SURVIVED STAGE ONE, NOT
CONFIRMED` in a probe's stage two; a night's stage-two pass that cannot be
read leaves its score red and no floor judged. Where a shard is named for
another reason too (its deadline, a failed baseline), the scoreboard says both
reasons and the names are joined: a shard that read five verdicts before its
stop and whose kept file the score cannot read has all its mutants not judged,
not the stop's alone.

**A mutant with no entry has no verdict (#1639).** The list a pass was given
is the authority, never the length of its file: a mutant of that list with no
entry in the pass's record is `NOT JUDGED` (stage one) or `SURVIVED STAGE ONE,
NOT CONFIRMED` (a probe's stage two), by name and counted, whether the file is
missing, does not read whole, or reads whole and is short, and whether the
pass ended or the stop reached it. One function says which mutants those are
(`without_entry`: the list given less the entries read), in the shard and in
the score. A pass that ended and whose file reads whole, with no entry for a
mutant it was given, is no clean pass either: the shard prints the pass and
each such mutant and ends on a code other than 0, 2 and 3, in stage one and in
stage two, of a probe and of a night, and a probe's shard and score name the
mutant. A stopped pass's kept file that reads whole and holds fewer entries
than the shard read is counted the same way by the score: the mutants that
lost their entries join the names the stop left, with both reasons said, and
no line says every mutant of a shard has its stage-one verdict while one lacks
its entry.

A reader of a cost says so and never reads a zero. `timing` refuses an ended
pass's or an ended re-run's file it cannot read, by the shard, the pass and
the file, and writes nothing; a stopped pass's it says in a line and reads no
minutes from (the shard did not end, and no mean reads its rows). A lone
re-run's bound by its own pass's baseline (`measured_rerun_seconds`) falls
back to the recorded worst of a whole-set re-run and prints the pass and the
file. The package says the stopped file it leaves behind, and a failed
baseline whose file cannot be read names no test and says that too.

The job's limit is 60 minutes and the shard's stop 50, derived in one place
(`PROBE_JOB_TIMEOUT_MINUTES`, `PROBE_SHARD_DEADLINE_MINUTES`): the job's limit
less the setup before the run step, the grace a stopped pass is given and the
package and upload after it. Stage one fits inside the first half by the plan,
so the 60 minutes the earlier probes held suffice; the confirmations get the
rest. On `rest` one survivor's stage two fits after a full stage one (623 plus
565 seconds), two do not, and no lone re-run of the whole set fits (up to 44
minutes by its worst): such a shard names them, and the reader dispatches a
probe of the files concerned (`probe_file`) or reads the candidates.

**Why a stage-one timeout is re-run in its own set.** The probe of the diff
`db0c2365..cc2c2e95` (run 48334896167, the BEEF surface, 126 mutants in 7
shards) ended every shard inside 20 of its 50 minutes, caught 103 and missed
none, and was red on five mutants `TIMEOUT, NOT RE-RUN`: a re-run of the whole
set was charged up to 2,478 seconds, more than any shard had left. Each of the
five had timed out in a stage-one pass whose baseline built in 6.5 to 10.8
seconds and tested in 15.2 to 26.0, so its re-run in that set is bounded by
under seven minutes. Twice the measured baseline is the margin: the re-run's
baseline is timed again on the runner that timed the pass, and one set's
baseline differed at most 2.06 times across that run's seven runners. The
bound only decides whether a re-run starts; one that runs past it is stopped by
the shard's own stop and is `TIMEOUT, NOT RE-RUN`, as before.
`.github/scripts/fixtures/nightly_mutants/probe_canary_rerun.json` holds that
run's stage-one passes, which `CanaryReplayOfItsTimeouts` replays: by the whole
set's recorded worst five timeouts are not re-run and the longest shard ends at
20 minutes; by each one's own pass all five are re-run, each taken to cost its
whole bound, and the longest shard ends at 32.

Until #1183's reshape a probe's shard was sized by a mean (40 minutes at a
surface's minutes a mutant, 1.875 on BEEF, 2.2 on `rest`), bounded at 60.
Three probes in a row lost most of their shards at the hour (runs 48262521729,
48262526165 and 48262530615, 2026-12-09): of 835 mutants listed, their score
jobs counted 818 outcomes (the `Caught, missed, timeout, unviable` lines: 124,
319 and 375), the missed among them survivors of stage one that stage two never
reached. They printed stage one caught 103, 270 and 228, stage two 0, 0 and 3,
the lone re-runs 0, 0 and 0: stage one had run in every shard, and the hours
went to the confirmations. A stage-one pass costs
42 seconds a mutant on the mean (79 at worst), but a survivor's stage two runs
the whole set (on `rest` a 10-minute baseline, then up to 9.4 minutes a
survivor, and one shard of 18 had 8 survivors), and a timeout with its lone
re-run costs 26 to 38 minutes. `.github/scripts/fixtures/nightly_mutants/probe_replay.json`
holds every mutant's recorded seconds and the entries the tool listed twice,
which `ProbeReplayOfThreeRuns1183` replays through the plan and the shard's
shape (each stage-one timeout's re-run in its own set taken to cost its whole
bound, by its set's recorded baseline, `stage_one_baselines`). Under the default
bound of 12 runner-hours, each shard charged its job's 60 minutes, as a surface
with no measured shard is (below), the number surface of the second run kept
whole as a money group is (below; 120 judged and 147 left out while the cut was
shared between its two surfaces):

| run | shards | longest job (min) | mutants with a stage-one verdict | left out, each named | duplicates dropped | timeouts not re-run (whole set, own set) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 48262521729 | 7 | 47 | 126 | 0 | 0 | 5, 0 |
| 48262526165 | 12 | 24 | 168 | 99 | 64 | 0, 0 |
| 48262530615 | 12 | 51 | 108 | 270 | 0 | 0, 0 |

Under a bound the dispatch's `probe_runner_hours` raises to 48, none is left
out: 7, 27 and 44 shards, the longest job 54 minutes, every one of the 771
mutants (835 less 64 duplicates) with its stage-one verdict; the timeouts not
re-run are 5, 6 and 1 with the whole set's re-run and 0, 0 and 0 with each in
its own set.

**A mutant the tool lists twice is judged once (#1183).** cargo-mutants lists a
source compiled under two module paths (`src/primitives/mod.rs` compiles
`bignum_engine.rs` as `bignum_engine` and `bignum_engine_big`) once a path, two
entries the same in every field; run 48262526165 ran 64 such mutants twice. The
plan counts each once by its file, line, column and replacement
(`mutant_key`, `kept_entries`) and says how many it dropped; the shard holding
the later copy drops it (`drop_twins`, reading the surface's whole listing), and
the shard holding the first runs it in a pass of its own by the first of two
slices of the tool's listing (`HALVES`: `--sharding slice --shard 0/2`), since
the tool lists every first copy ahead of every second. Each shard lists its
candidates by cargo-mutants' own `--in-diff` of the diff (27.1.0), one of the
round-robin shards of that listing. The score job lists each missed mutant (its
file, the lines of its span, the mutation and the stage whose set it survived)
with the counts, sums each surface's shards (its mutants on the diff, its
shards, caught, missed, timeout and unviable), judges no floor (the floors
judge complete runs alone), and checks that each shard ran on the plan's diff
by its digest. A shard of the plan that did not run to its end (no evidence, a
record stopped by its deadline, one a pass of which failed its unmutated
baseline, named with the tests that failed, or one without the `finished` mark
a shard writes when it ends, which a job cancelled or timed out at its limit
never writes) is named red with the count of its mutants without a stage-one
verdict (`CANCELLED` where its job ended first, `NOT JUDGED` where its own stop
or a failed baseline did), its files read `UNFINISHED`, every verdict it wrote
scored beside the finished shards', and the probe never reads as nothing
missed. A pass whose baseline failed does not stop the shard: its other passes
and its confirmations run.

**The tool is built once a run (#1183).** The pin job builds cargo-mutants from
its versioned source at `CARGO_MUTANTS_VERSION` (27.1.0, the pin `ci.yml`'s
`checks` job installs) and carries the binary to every shard in the plan's
artifact; a shard installs it, refuses any other version, and builds nothing.
Each shard built it until then, 83 seconds on the mean (60 to 102) on the three
probes' shards.

**The floors at an older commit.** The score step reads the floors from the
measured commit's `docs/ratchets/tree.json`. A commit older than the record's
split into `docs/ratchets/` holds them in `docs/ratchets.json`, the same
`mutation_floors` member, which the step reads in its place and names. A
probe of a diff judges no floor: its header says `Floors: none judged (a probe
of a diff judges no floor).` A probe of a file at a commit holding neither
record reads none: it prints every finished shard's scores under `floors: not
read at this commit (<why>)`, judges no row against a floor, and is not red
for that reason (`floors_at_commit`). That leniency is a probe's alone: a
night, a complete run, one surface of it, or a run with no plan, at a commit
holding neither record, is red with `no floors record: neither ... is at this
commit`, since a run meant to judge the floors never passes without reading
them. Run 48208014598 probed a range whose
commit predates the split and printed no score at all, the step failing on
`No such file or directory: 'docs/ratchets/tree.json'`. A diff whose lines meet no mutant runs no shard and
the score says so, green. No record is written, and the fuzz stage, both
full-set dispatches and the bench skip.

**Every file under `src/` is in a probe's reach (#1187).** A probe of a diff
measures every `.rs` file under `src/` the diff changes: a file no surface names
(outside every surface's home, `SURFACE_HOMES`, and no test-only module) is
measured in shards of its own, `rest <i>/<n>`, cut by its mutants on the
diff as a surface's are (#1183), beside the surfaces' shards (`probe_files`). The `rest` shard builds the Test Suite's word,
`full,http,websocket` (the WebSocket transport is outside `full`), skips no
unit-test module (it spans every module) but the cost checks every surface
leaves to the full gate, takes the largest surface's minimum test timeout, and
runs the two stages as a surface's shard does. A file of a module directory,
or a crate-root file a directory of `src/` shares its name with (`src/error.rs`
takes the module `error`'s set), takes its module's direct set (#685); a file
of a top module `src/lib.rs` declares without `pub` (`src/outward_client.rs`,
`src/public_address.rs`, `src/util/`), which no test can name, takes the
binaries of the modules calling it (`Tree.users`, the callers' level, #1752);
any other crate-root file (`src/lib.rs`) is no module the tests' graph keys
by, so its set is the binaries naming it, by its row or one of its items (or,
where none does, by a type its `impl` blocks are for, #1780). A
`rest` file whose set holds no binary (no test names its module, its row or
one of its items, nor, for a module the crate does not make public, uses a
module calling it: `src/send_rule.rs`) is refused by name, in the pin job and
again in the plan, so the run is red and the file is never measured against
`--lib` alone; a file whose stage one alone is empty (stage one, below: no row
under `tests/rows/` names it and no test names one of its items) runs stage one
on `--lib` and sends its survivors to stage two with the shard's whole set, as
a surface's file does. `rest` is the probe's alone: it is no surface of
`SURFACES`, so no complete run, night, record, floor or `surface` dispatch
holds it (and `nightly_mutants.py run --surface rest` refuses to run from any
plan but a probe's), and the complete run's matrix and cost are what they were.
`probe_file` still names a measured file of the six surfaces.

**The probed head (`probe_head`).** Empty by default (the dispatched commit),
or a branch of this repository or a full sha on one: the pin job reads the
head from its checkout's branches (it fetches every branch) and pins it in the
commit's place, refusing a head no branch holds (a pull request from another
repository) in words, a head with `commit`, and a head without `probe_base`.
The workflow and its scripts are the dispatched commit's, the head only the
tree measured: the pin job, the shards, their tail and the score put the
dispatched commit's `.github/scripts` in place of the head's before any step
reads them. So any open pull request of this repository is probed from
`main`'s copy of the workflow, its head's own copy unread:
`gh workflow run nightly.yml --ref main -f mode=incremental -f
probe_base=origin/main -f probe_head=<its branch>`.

What a probe's jobs hold: the workflow names no repository secret, and no step
of the pin job, the shards, their tail or the score is handed a token under a
probe. The pin job (`contents: read`, `actions: read`) has one step that is
handed one on a night, the record's lookup (`GH_TOKEN`), which skips under
either probe; the shards, their tail and the score (`contents: read`) have
none. Their checkouts (the repository, the scripts, the conformance corpus)
take the job's own read token inside the checkout action, never persisted
(`persist-credentials: false`).

Under `probe_head` the pin job, the shards and their tail take root from the
job's user before any of the head's code runs, in the step right after the
dispatched scripts are in place (`Drop root before the probe's head is built`):
while sudo is still held it closes the container socket to root alone and sets
the kernel to refuse a debugger's attach to a process that is not a child, then
removes the user from the groups that reach root and removes its sudo rule; it
then proves each shut (`sudo -n true` fails, the socket is not writable, the
attach setting reads 1 to 3) and fails the job otherwise. So the head's build
scripts and tests are not root on the runner and cannot read another process's
memory there. The scripts are the dispatched commit's until the head's own code
runs: its build scripts and tests run as the job's user and can rewrite what
that user owns, the workspace and the files the later steps of that job run
among them, so a probe's shard evidence is as honest as the head; the score job
reads it from a clean checkout, and a probe is a reader's aid, never a gate.
The full sets' and the bench's dispatches, whose runs read the repository's
secrets (the dependents' read token, the bench's corpus token), skip under
either probe.

A probe holds one slot a shard of its plan (each surface's, the `rest`
surface's among them, each cut so its stage one fits half its job), and its shards run at
most the run's `max_parallel` at once (the window's figure, or the dispatch's
`heavy_max_parallel`), split into the window's waves and a tail as a night's
are. The count of its shards is bounded by its runner minutes (below): a probe
of more mutants than they hold is cut and names what it leaves out, and never
takes more of the nightly's slots than its `max_parallel` gives it. A full run's
concurrency group is the dispatched ref's (`nightly-<ref>`), one run at a time,
never cancelled in progress. A probe's group carries the head it measures and
its file after a space (`nightly-<ref> probe <head> <file>`: its `probe_head`,
else the commit it measures, `commit` or the dispatched sha, then its
`probe_file`, empty for a diff probe), so two probes of different heads, or of
different files at one head, dispatched at `main` run side by side and beside a
night (give each `-f heavy_max_parallel=1` while a night runs), and two of one
head and file run one after the other. No ref name holds a space, so a probe's group is never a full
run's. GitHub keeps one pending run per group and cancels it when a later run
of the group is queued: until #705's fold every probe dispatched at `beta`
shared the full run's group, so a third dispatch cancelled the second while
both waited behind the first (run 46545563679, 2026-12-01). A third dispatch of
one head and file still cancels that pair's pending second.

A probe's shard and its tail are bounded at 60 minutes (`timeout-minutes`,
`PROBE_JOB_TIMEOUT_MINUTES`, which the scripts' tests pin to the workflow's
literal), a full run's at 345. The shard stops itself before that: `run` takes, for
a probe's plan, the smaller of the step's `--deadline-minutes` and
`PROBE_SHARD_DEADLINE_MINUTES`, which is derived from the job's limit in one
place (60 less 5 minutes of setup before the run step, the 2 a stopped pass is
given to end, and 3 for the package and the upload: 50). A confirmation the stop
reaches is stopped and named (above); a shard its stop reaches inside stage one,
which the plan's sizing keeps it from, writes its record with `not_judged`, every
mutant of it without a stage-one verdict by name, and its package and upload
still run, so the score names the shard `NOT JUDGED` with those mutants; a shard
whose job is cancelled is still named `CANCELLED`.

**A probe's runner minutes are said before a shard starts, and bounded.** The
plan writes `probe_runner_minutes` (its shards, the minutes they are budgeted,
their job limits in all, the bound and why, each surface's measure) and prints
them with the shards' line. The bound, `PROBE_RUNNER_MINUTES`, is 12
runner-hours by default; the dispatch's `probe_runner_hours` raises it for one
run, to at most 96 (`probe_runner_bound`), and a plan without a probe refuses
it. A probe's shard jobs run at most 12 at once (`PROBE_MAX_PARALLEL`), whatever
the window's figure or `heavy_max_parallel` gives. A probe past its bound is
cut (`probe_cut`), six measured groups before any other: every shard of the
interpreter, the BEEF and Merkle readers, the wire, the substrates and the
numbers is kept (`PROBE_MONEY_SURFACES`, the money groups), and a bound those
shards alone pass refuses the plan, in the pin job, with the hours that hold
them (`a probe funds its money groups whole and cuts none of their shards: ...;
dispatch it with probe_runner_hours=<n>, or its shards in parts with
probe_shards`; a probe of a file is told its hours alone). The minutes
left are shared among the other surfaces (identity, and `rest`, the files no
surface names; `rest` holds the keys and signatures, the hashes, the sighash,
the transaction's own reader, writer and fees, the key deriver and the proto
wallet, `auth`, `overlay`, `kvstore` and `registry`, so a bound that cuts it
leaves such code not judged: the probe is red and names each mutant): a share
of each one's round-robin shards from shard 0 (one each
to begin with, then each surface's share of the minutes left by the minutes its
other shards are budgeted, then a shard more wherever one still fits), so what
it keeps of such a surface is a uniform sample of its mutants (of an assigned
surface, #514, the sets its listing names first), and
`probe_left_out` names every mutant it leaves out by the tool's own listing
(the i-th mutant listed is shard i mod n's), printed `NOT JUDGED: left out by
the bound` on the scoreboard with the dispatch that runs those shards alone and
the hours that hold the whole plan in one run (a probe of a file: the dispatch
that runs the file whole under those hours). A probe that left a mutant out
is red by that alone (`<n> mutants NOT JUDGED: left out by the bound`): a
mutant no shard ran is not a caught one.

A probe that judged nothing is green only where its plan lists no mutant. A
bound that would hold no shard of a plan is refused in the pin job, naming the
shard a bound reaches before any other and the minutes that hold it
(`no_shard_refusal`), and the score of a plan that lists mutants and holds no
shard is red on each of them (`<n> mutants NOT JUDGED: left out by the bound`
where the plan records a cut, `<n> mutants NOT JUDGED: the plan holds no shard`
otherwise), whatever emptied the plan.

**Another dispatch runs only the shards a diff probe's bound left out.** The
dispatch's `probe_shards` names shards by their labels
(`<surface>-<index>-<count>`, apart by commas or spaces:
`rest-27-48,rest-28-48`), and the plan keeps those and no other
(`named_shards`). It is a diff's input: a diff is judged mutant by mutant (red
on each one missed), so what its runs judge adds up, while a file is judged by
its floor, which no part of its shards can judge, so `probe_shards` with
`probe_file` is refused. The plan is made as the earlier run's was, from the
same head and the same diff: the dispatch that run prints gives `probe_head` as
the commit it measured and `probe_base` as the diff's merge base, so neither
moves with a branch, and a shard's label means in the later run what it meant
in the earlier. A label that is no shard of the plan is refused beside the
plan's shards, before any job. The plan records the shards named and the ones
not named (`probe_only_shards`); the score says `ONLY THE SHARDS NAMED`, counts
the other shards' mutants as another dispatch's and is not red for them, so
such a run is green where its own shards are. The named shards are bounded as
any probe's, each kept or left out by its label, whatever index the part begins
at: a money group's named shards are kept whole or the plan is refused, the
other groups keep their leading named shards, and what does not fit is left out
and named again with its own dispatch. Following each printed dispatch in turn
runs every shard of the plan once (`ProbePlanSaysItsBudget` follows one diff's
dispatches to its last shard). Dispatch the parts of one head one after another: they share
the probe's concurrency group, and a part queued behind a running one is
cancelled by the next.

A probe's jobs hold no token, so no run reads another's score. The scores are
read as one where they are downloaded, the earliest run's before the others:

```sh
gh run download <earlier run> --name mutation-summary --dir <earlier>
gh run download <later run> --name mutation-summary --dir <later>
python3 -B .github/scripts/nightly_mutants.py join \
  <earlier>/mutation-summary.json <later>/mutation-summary.json
```

`join` refuses scores that are not one probe's (a probe of a file's, another
commit, diff or listing, a shard two of the runs judged, a surface in shards of
two counts) and
prints the joined score in the scoreboard's own lines: each missed mutant, each
shard that did not finish, each survivor not confirmed and timeout not re-run,
the shards no run was given with the dispatch that runs them, and the totals
summed. It exits 0 only where every mutant of the plan was judged and no run is
red for another reason than the shards its bound left to a later run.

**The bound counts the minutes shards measure, not their job limits.** Each
shard of a probe is charged `budget_minutes` (`probe_budget_minutes`): its
surface's measured minutes a shard that no mutant accounts for, plus its
measured minutes a mutant times the shard's mutants, the sum times 3/2
(`PROBE_BUDGET_MARGIN`), rounded up, never more than the job's 60. The measures
are means over the probe shards recorded in `.github/scripts/probe_minutes/`
(`probe_measures`), one file a run, each the `timing` operation's output for
that run (`nightly_mutants.py timing --artifacts <the run's artifacts> --jobs
<its jobs, as the API lists them> --run-id <id> --commit <the head it measured>
--output .github/scripts/probe_minutes/run-<id>.json`): a row a shard with its
job's minutes, its mutants and the minutes the tool spent building and testing
them in its two stages, the minutes no mutant accounts for the job's less those
(the setup, the passes' baselines, a lone re-run, the package and the upload).
A run's rows of a surface are read only where every
one of them ran to its end, so a stopped shard's minutes are never taken for a
mutant's, and only where every one of them ran its tests at the opt-level the
surface's shards run at today (#1183; a row with no level is 0): a measure of
another level is named in the plan's line with its run and not read. A file there that is no `timing` output of the schema
`shard-minutes/1` stops the plan (`PROBE_MEASURE_SCHEMA`), so no measure is read
in another form's fields. The files stand beside the script and not under
`docs/`: a probe of
another head (`probe_head`) takes `.github/scripts` from the dispatched commit
and everything else from the head, so a measure kept elsewhere would be the
probed head's, absent on an older head and the head's own word on any. A
surface no run measured is charged its job's 60 minutes a shard, as every
surface was until this budget, and the plan's line says which surfaces are
charged which way. A new measure is a file added there by the command above,
after a probe whose shards all ended.

The mean and a margin, where the limit stood, because the bound holds a sum:
the minutes of many shards together stay near the sum of their means, where the
limit is the most one shard can take. Nothing else of a shard moves: how many
mutants it holds (stage one inside half its job, by the worst recorded costs),
its stop at 50 minutes and its job's limit of 60 are as they were, so the
budget decides how many shards a bound holds and never how long one may run.
A probe can therefore still take its shards' job limits in all, which the line
prints beside the budget (`at most`); one shard can pass its own budget, and the
sum is what the margin holds.

The run that showed the need: the probe of a diff of 265 mutants (run
48392796420, 2026-12-09: 214 on `numbers` in 11 shards, 51 on `script` in 6)
was charged 60 minutes a shard, kept 12 of its 17 shards under the default
bound and left 73 mutants out. Its twelve jobs took 5.1 to 26.4 minutes, 184 in
whole minutes (190 by their seconds) of the 720, and the probe was red for the
mutants it had not run. `.github/scripts/fixtures/nightly_mutants/probe_budget_replay.json`
holds that run's listing and what its plan recorded, which
`ProbeBudgetByMeasuredMinutes` replays: charged its job limits the plan was the
run's own cut (12 shards, 57 and 16 mutants left out by name) and is refused
since, both surfaces being money groups, with the 17 runner-hours that hold
them; by the measured minutes its 17 shards are budgeted 561 of the 720 (the
twelve that ran 404, against the 190 they took) and none is left out.
Each of the two recorded runs,
budgeted by the other's shards alone, is promised more than it took (285
against 200, 308 against 190). A diff that does not fit is still cut: that
run's number surface and a BEEF diff beside 60 mutants of identity and 400 of
`rest` keep every shard of those two and a share of each of the others,
every mutant of what is cut named.

The runs that showed the rest (2026-12-11). Runs 48729042673 and 48742885680
probed two heads of one change to the BEEF and Merkle readers (116 and 128
mutants). No run had measured either surface, so each of their shards was
charged its job's 60 minutes: 846 and 906 minutes for 16 and 17 shards, 13 of
each kept, and 20 and 28 mutants left out (16 and 24 of them the BEEF
surface's). The shards then took 10.4 to 35.0 minutes on BEEF (18 shards) and
6.0 to 20.0 on Merkle (4). Their minutes are recorded since
(`run-48729042673.json`, `run-48742885680.json`), and the same two diffs are
budgeted 482 and 520 minutes, every shard kept. Run 48744282387 (219 mutants,
10 of the number surface and 209 of `rest` in 48 shards) was cut by the bound
itself, both surfaces measured: 1,115 budgeted minutes, 31 of 49 shards kept,
72 mutants of `rest` left out. Its own `rest` shards took 7.7 to 51.9 minutes
(20.4 the mean), more than the plan had charged, so by the measures that now
hold them the same diff is budgeted 1,211 minutes and keeps 28 shards: the
number surface's one and 27 of `rest`, 84 mutants named as not judged, with
the dispatch of the 21 shards left (504 budgeted minutes, inside one more run's
bound) and the 21 runner-hours that hold the plan in one run.

**A probe's report names the tests that caught each mutant.** The tool's
`outcomes.json` says a mutant was caught and names no test; its log of the
mutant holds libtest's `test <name> ... FAILED` lines (`test <name> - should
panic ... FAILED` for a `#[should_panic]` test, read by its name alone, as a
failed baseline's log is read too), and the logs are not
kept (below). A probe's shard reads them when a pass ends (`caught_by`,
`catchers_of`) and writes into `run.json`, for each mutant the pass caught, the
names of the tests that failed (five at most, sorted, and the count of all)
and the test binary the log ran last, its hash dropped: cargo stops at the
binary whose tests failed, so that binary is the one that caught the mutant and
the binaries after it did not run. A name is kept only in the form of a test's
path (`CAUGHT_TEST_NAME`), since a test's own output can print a line of that
shape, and the score reads a record's entry only in the same forms
(`read_catcher`, its count of all no more than `CAUGHT_FAILED_MOST`), so a
record a head's own code wrote puts no other text on the
scoreboard. The score job prints them under `### Caught mutants and the tests
that failed`, the last section of `mutation-summary.md`, one line a caught
mutant with the stage that caught it, and the same rows are `stage_kills` in
`mutation-summary.json` (`caught_by`); a kill whose record names none says so.
The section holds 500 rows at most (`CAUGHT_LINES`): a step's summary holds
one mebibyte and a probe under a raised bound can catch thousands, so past the
500 one line counts the rest and names `stage_kills` of
`mutation-summary.json`, which holds every row.
The cost is a few hundred bytes a caught mutant in a shard's `run.json` and one
line of the summary. A night and a complete run record none: their records and
scoreboards are as they were.

**The mode line says both counts where they differ.** A probe of a diff prints
`Mode: ... (<n> files, <m> mutants)`, the mutants the plan's own listing of the
diff. Until this change the figure was the sum of the candidates of the shards
that reported, so the run above printed 192 where its diff held 265: the 73
between them were the mutants the bound had left out. Where the two differ the
line now reads `<m> mutants on the diff, <k> of them candidates of the shards
that reported`. The second figure is the lower one where the bound left shards
out, where a shard left no record, and where a shard took a stated field
deletion out of its candidates (#705, above); in the last case every shard
reported, so the line counts candidates and calls no shard missing.

The lone re-runs use copied source trees, with `--in-place` absent; the stages
run in place (above). Both copies and build products are under the runner's
temporary directory, outside the checkout.
One worker per shard prevents independent copies from sharing mutable build
products through a single `CARGO_TARGET_DIR`.
The mutation runner enables `CARGO_INCREMENTAL=1`, including when the host
environment disables it, so each mutation can reuse the baseline's compilation.

The test command is `cargo test --features "full,http" --locked --lib`, followed
by one `--test NAME` for every target of the shard's selection (below, "The
selection", #685). The wire surface's word is `full,http,tracing`
(`SURFACE_FEATURES`, #603): `src/wallet/wire/diagnostics.rs` is compiled only
under `tracing`, which is outside `full`, so under `full,http` its two mutants
rewrote unbuilt text and read `missed` in the complete run of 2026-11-04; the
wire surface also runs `wire_tracing_sink` beside its selection
(`SURFACE_TESTS`), where its kills live. The script surface's word is
`full,http,a8-read-in-place` (#601): `src/script/cursor.rs` was compiled only
under that unstable feature, outside `full`, until #601 step 6 put the chunk parse
on it (its `count_from`, `push_only` and the interpreter's `Bytes` program needed
it until the in-place read became every build's; the word keeps the feature,
which now turns nothing more on), so under `full,http` its mutants then
read `missed` (0 caught of 106 on its pull request's probe); its kills are the
library's own tests, which `--lib` runs. The number surface's word is
`full,http,internal-test-doors` (#514): `src/primitives/number/`,
`src/primitives/bignum_engine_int.rs` (`BigNumber`'s engine on the number type)
and `src/script/spend/num_int.rs` are the engine every build runs since #514's
switch, its differential doors built with `internal-test-doors`; the script surface
leaves `num_int.rs` to the number surface so one file is measured once
(`SURFACE_EXCLUDES`, a `--exclude` on its command); the number surface's tests are
the library's unit tests alone (`LIB_ONLY_SURFACES`: the type's own, the
interpreter's opcode arm against `num-bigint`'s own arithmetic, the engine's
differential and `BigNumber`'s differential against its first engine). The other three
surfaces keep `full,http`. The same target selection
applies to `cargo test --no-run`. The library commits no `Cargo.lock`, so each
mutation job runs `cargo generate-lockfile` in its checkout before cargo-mutants
copies it: `--locked` then holds the baseline and every mutant to one graph
(#574). Cargo runs every test binary through
`.github/scripts/test-runner-memory-ceiling.sh`
(`CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER`), which sets `ulimit -v` to
4,000,000 KB (`MUTANTS_TEST_VMEM_KB`), well under half the 16 GB hosted runner,
since a doubling Vec touches up to the ceiling before its next reserve fails: a
mutant whose loop allocates without bound aborts on the refused allocation and
is caught, where it once exhausted the runner before its test timeout; the
baselines peak at 805 MB of address space, and a step before the mutants runs
the library's test list through cargo and fails unless the runner's marker
(`MUTANTS_CEILING_MARKER`) records that limit (#577). The library target is essential: it includes
the codec and interpreter's inline tests. Unit tests are scoped with libtest
`--skip` arguments to keep the relevant source namespace: `script`, `transaction`
for BEEF, `transaction::merkle_path`, `wallet::wire`, or `wallet::substrates`.
Integration suites run in full except the BEEF cost check named below. All
skips are recorded in the exact command in each run artifact.

BEEF omits the independent `transaction::merkle_path` unit namespace. Merkle
omits its three randomized `linear_root_equivalence_tests`, whose exhaustive
rescans take minutes in a debug build, and retains its focused unit tests and
the three integration suites below. The full CI library gate and the
full-suite check retain those randomized tests; a mutation score never claims
they ran for each mutant. The mutation loop also omits `merkle_path_cost`,
`beef_deep_chain`, `beef_stream_deep`, `beef_stream_pause`,
`beef_stream_linear_spend`, (since #685 brought it into the wallet surfaces'
reach) `wallet_http_json_linear_432` and (since #705's probe) `overlay_ship_discovery_804`
(`COST_CHECKS`): these include
large stress cases, wall-clock bounds and time ratios, which remain in the full-suite
gate. `overlay_ship_discovery_804` holds three tests of 16 MiB BEEFs at once, about
3.2 GB resident, past the shards' 4,000,000 KB virtual-memory ceiling, so a whole-set
baseline holding it aborts before any mutant (run 46372808784); the next binary of the
script set peaks at 0.8 GB. Within `beef_stream`, `the_whole_path_walks_a_wide_bump_in_linear_time`
also stays in that gate on every surface, so its wall-clock bound cannot count as a caught mutant.
HTTP tests use `wiremock`; the job has no wallet
credentials and makes no live wallet call.

| Surface | Files mutated | Integration test targets since #706's rows (#685, the direct reading) |
| --- | --- | --- |
| script | `src/script/**/*.rs` | 138: the binaries naming `script` (a `bsv_rs::script` path, a crate-root re-export of it, or a row's Modules cell naming it) |
| BEEF | `src/transaction/beef*.rs`, `src/transaction/beef/*.rs`, `src/transaction/beef_stream/*.rs` (the last two since #705) | 107: those naming `transaction` |
| merkle path | `src/transaction/merkle_*.rs` (since #705; `merkle_path.rs` and `merkle_path_walk.rs` until then) | the BEEF surface's 107 (one module) |
| wallet wire | `src/wallet/wire/**/*.rs` | 131: those naming `wallet` |
| wallet substrates | `src/wallet/substrates/**/*.rs` | the wire surface's 131 (one module) |
| identity | `src/identity/*.rs` (since #705; the five files one run measured until then, #907 line 4: `client_attributes.rs`, `query_bounds.rs`, `evidence.rs`, `contacts.rs`, `contacts_cache.rs`) | 53: those naming `identity`; the five floored at their measured scores (93, 100, 100, 100, 86), every other file at the default 80 until a run measures it |

**Every file of a surface is measured** (#705). A file split off a measured file
stays in its surface: the splits that keep a file under its line ceiling move
code into new files, and a surface named by a list or a narrow glob left them
out. The reading of the complete run of 2026-12-02 found the BEEF surface
measuring 8 files and the Merkle surface 2, while 13 files under
`src/transaction/beef/`, 11 under `src/transaction/beef_stream/` and five Merkle
siblings (`merkle_node.rs`, `merkle_path_batch.rs`, `merkle_path_legal.rs`,
`merkle_path_tsc.rs`, `merkle_path_verify.rs`) held the surfaces' code in no
set; the identity surface measured 5 of its 23 files (one of the others,
`contacts_actions.rs`, split off `contacts.rs`). Since then each surface names
its home (`SURFACE_HOMES` in `nightly_mutants.py`: `src/script/`,
`src/transaction/beef`, `src/transaction/merkle_`, `src/wallet/wire/`,
`src/wallet/substrates/`, `src/identity/`) and every `.rs` file whose path
begins with one is in its surface's set, test-only, or a row of `OUTSIDE_SETS`
with its reason (its two rows, `cursor_ranges_tests/coinbase.rs` and
`cursor_ranges_tests/held.rs`, child modules of a test-only module); the scripts'
tests refuse any other (`files_outside_sets`), so a new split file joins its
surface or the scripts' tests fail: on its own pull request, in the `checks` job's
mutants-entries step, and in the nightly's `source` job, which runs them before the
plan. (Until the recount at v0.9.0 no check of a pull request ran them: the release's
commits added `src/script/spend/conditional.rs`, `src/transaction/beef/parse_budget.rs`,
`src/transaction/beef_stream/bump_root.rs`, `src/transaction/beef_stream/content.rs`
and `src/identity/display_validation.rs`, each a source file of its surface and
measured, and the pins of 56 script, 32 BEEF and 23 identity files stopped the night's
run at its `source` job on a tree of 57, 35 and 24.) The gate paths are the script, BEEF and Merkle
surfaces' every file (`is_gate_path`). The sets grew from 765 to 1,449 BEEF
mutants, 87 to 175 Merkle and 235 to 981 identity (as listed; 234 identity
mutants measured); script (2,556), wire (747)
and substrates (1,162) did not move. Listed again at v0.9.0 (`2183a04e`,
`SET_MUTANTS`): script 2,548, BEEF 1,511, Merkle 222, wire 746, substrates 1,153,
identity 995.

**The selection** (#685, decided on 2026-11-03, the row and at
16:1xZ; `selection` in `nightly_mutants.py`). A measured file's test targets are
every integration binary that names its module, with `--lib`: the direct
reading (`Tree.direct` in `affected_tests.py`, the run's alone), the binaries
whose sources name the module by a `bsv_rs::<m>` path or a crate-root
re-export, or whose row names it in its Modules cell (since
#706; a row named it or a file of it anywhere in its text before; a binary's
row is the one line of `tests/rows/<stem>.md` since the rows moved one a file,
and `tests/CLAUDE.md`, "Files", holds its rules). A pull
request's plan (`reach`, #680) reads `Tree.users` instead: those binaries and,
one level, the binaries of the modules whose library code names `crate::<m>`;
the run does not take the callers' level, where a build and not a run per
mutant is the cost (save a probe's file of a top module the crate does not make
public, which no test can name: #1752, the `rest` shard). The branch's reading before the fold took it and put 216
of the 283 binaries in a script file's set, about 5,237 to 8,090 estimated
shard-minutes against the 903 of run 41347058507 (the fixed lists; the complete run 41753882105
under the direct reading measured 4,438, below). Three of that reading's targets are
left out: a binary reached only by reading the source's text (the six `arch_*`
walks of `src/`, a literal naming the file), since a mutant rewrites the text it
reads and its verdict on the text tests no behaviour; the binaries the Test Suite
runs apart (`memory_profiling`, `wire_tracing_sink`; the wire surface runs the
sink beside its selection since #603, not through it); and the cost checks
above. Every source of a module reaches the same binaries, so the 85 measured
files' sets are three: 138 for the 43 script files, 107 for the four BEEF and
Merkle files, 131 for the 38 wire and substrates files (median 138; 136, 104 and
134 at `2d3f5fd1`, before #706's rows; with the callers' level 214, 204 and 164,
216, 206 and 166 before). A file the
rule names no binary for runs `--lib` alone and the plan names it (`lib_only`;
none at `2d3f5fd1`). Both findings' tests are in the direct sets by their
`bsv_rs::script` paths: `tests/pubkey_encoding_660.rs`,
`tests/pubkey_point_shapes_660_adv.rs` and `tests/p2pk_hybrid_625.rs` name
`bsv_rs::script` items, and their `tests/CLAUDE.md` rows named no module then
(the rule read of `59eeedcc`; the fold's text had said the rows name `script` and
the templates); since #706 the three rows name `primitives` and `script`. cargo-mutants runs one test command per shard, so a shard
runs the union of its files' sets (`surface_tests` in the plan, the night's
files' union; a complete run's is the surface's). Until #685 each surface ran
the fixed list its row named (the script surface `tests/script_*.rs` and five
targets, 45 at `55424846`): the #660 tests (`tests/pubkey_encoding_660.rs`,
`tests/pubkey_point_shapes_660_adv.rs`) never met `src/script/spend/key_point.rs`'s
mutants nor `tests/p2pk_hybrid_625.rs` `src/script/templates/multisig.rs`'s, so the
measured scores left out kills the suite had (#681's opening change, PR #684). Every
target of the five fixed lists is in its surface's set.

**Two readings, two rules.** The callee rule (2026-11-03 00:1xZ, #666) is the
PLAN's: which measured files a night re-measures, a changed file's own and those
of the modules naming its module (`callee_added` in the plan). The direct rule
(#685, decided on 2026-11-03 16:1xZ) is the RUN's: which targets a
mutant's tests are, the binaries naming the file's own module, no caller's. No
reader takes the one for the other: a caller's files are re-measured when its
callee changes, and its binaries are not run against the callee's mutants. One side effect stays: the
unit-test `--skip` prefixes apply to every binary of the command, and on the
script surface they skip six integration tests (of 2,503 listed on one host),
all in `wallet_originator_option_329` (its `auth::`, `identity::`, `kvstore::` and
`registry::` modules); the fixed lists' targets were under the same prefixes.

**What the direct reading leaves uncounted: the reading's stated limit.** The
score is the measured file's under the targets that name its module, not the
whole crate's; no reader takes it for the whole. A binary that reaches a module
only through a caller (it names `bsv_rs::transaction` and the transaction code
calls `crate::script`) is not in that module's set, by construction: its kills
of the module's mutants are not counted. Since #706 a row names modules by a
convention a guard pins (`tests/CLAUDE.md`, "Files"). Its Modules cell
names at least the modules its binary's source names by a `bsv_rs::<m>` path or a
crate-root re-export (a type or, since the #708 fold, one of the fourteen
functions such as `bsv_rs::sha256`), over the binary and the module files it
declares; a row shared by several files names each file's apart (`` `a.rs`:
`m`; `b.rs`: none ``), its union no file's, so the #537 and #544 rows no longer put
their twelve binaries in the `identity`, `kvstore`, `registry` and `storage` sets
(five #544 files in `primitives`) their sources never name.
`tests/arch_tests_claude_rows_name_modules_706.rs` refuses a binary without a row,
a row naming fewer, a shared row without a part per file and a stem named in
two rows (#712: every reader keys by the stem and keeps the last copy);
`.github/scripts/rows_from_sources.py` writes the cells, and its `--check`, the
guard's refusals in Python, runs in `checks`' plan step. That clause moves no selection: `Tree.uses` reads the source already.
What moves one is the caller clause, a module the binary reaches only through a
caller named where the row's description says the binary exercises it. It is a
judgment, applied once by the writer's word list (`CALLER_WORDS`; a shared row
takes none, its description being every file's), and its six pairs are frozen in
`tests/caller_modules_706.txt`, which the guard and `--check` both read:
`beef_order_held`, `beef_stream_603_s4` and `registry_integration_tests` in
`script`, `auth_fetch_423_payment`, `wallet_http_json_pending_432` and
`wallet_http_json_success_bytes_365` in `transaction`. `affected_tests.py` reads
the cell alone (`row_modules`; a row of four cells, the table before #706, by the
old patterns), so a description pointing at another file's witnesses
(`src/identity/...` in an auth binary's row) puts no binary in that module, and
reads a re-exported name only through the crate's path (`used_modules`; the word
reading took `WalletFaultFamily::Transport` for `auth` and a comment's "Address"
for `script`). The class (`Tree.users(m)` less `Tree.direct(m)`, less the
`arch_*` walkers, the two apart and `COST_CHECKS`) is 76 script, 97 transaction
and 33 wallet binaries since #706. Before #706 it was 80, 102 and 32: the rule
read of `59eeedcc` (2026-11-03), which the docs fold recomputed from
`affected_tests.py`'s `Tree` on `59eeedcc` (a read-only script; 81, 103 and 33
before the exclusions, one cost check each); #706's change before its fold gave 76,
97 and 27, the six binaries the shared rows' union put in `wallet` since back in
the class. Every one of the 287 integration binaries has a row, and 19 rows name
no module (the 17 `arch_*` files, `readme_examples`, `wallet_fault_439`, whose
names are `error`'s); before #706, 233 of the 256 rows of a binary named none by
`row_modules` (a `src/<m>/` path or a `` `<m>::`` path in the row; the rule read
gave 223 of 256, which the docs fold did not reproduce by that reading or a looser
one). The rows decide little: three script and three transaction binaries are in
a set by their row alone, the six frozen pairs, and no wallet binary (before #706
none, none and one, `primitives_public_key_forms_498` by its description's
pointer). On #703's night a changed row re-measures the files of the modules its
reading gains or loses: the night after #706 lands re-measures the script, BEEF,
Merkle, wire and substrates files once (the record: `docs/lanes/fix-706.md`).

The globs include files directly in each directory and its descendants.
The rows under `tests/rows/` document these suites, one row a file. The conformance targets read the
ts-stack corpus and skip, passing vacuously, when `BSV_CONFORMANCE_DIR` names
no `META.json`. Since #602 each mutation job checks the corpus out as `ci.yml`'s
`checks` job does for its vectors step (`bsv-blockchain/ts-stack` at
`57c5f13055b555b83c1ef368fff3650abd21b6ef` since #1080 (`edf6e03dad39bd7bc4fc6e73e64de3a2b6f805c9` until then), the commit the pinned totals were
audited against, sparse `conformance`, no credentials, `path: ts-stack`), sets
`BSV_CONFORMANCE_DIR` to `$GITHUB_WORKSPACE/ts-stack/conformance` in the job's
environment and asserts `META.json` before the baseline, so `conformance_scripts`
(script surface) and `conformance_beef` (BEEF and Merkle surfaces) run the
corpus's script evaluation (5,122 vectors since #1080) and BEEF vectors against every
mutant. The runner passes its environment to cargo-mutants, which passes it to
each test run in its copy of the tree; the variable names the checkout's corpus,
not the copy's (cargo-mutants also copies the `ts-stack/` directory, about
10 MB, since it is not ignored: harmless). Unset, the suites' default
`../ts-stack/conformance` resolves against that copy under `TMPDIR`, never the
checkout, so a mutation run without the variable reads the narrow figure even
with ts-stack checked out beside bsv-rs.

The sibling script harness remains the other oracle; since #97 (S1) it runs on
every pull request into beta and every push to beta, with no reach filter (about
1m7s on GitHub; `tests/sibling/CLAUDE.md`, "When it runs: always") (`ci.yml`'s `sibling` job, one command:
`.github/scripts/sibling_harness.py run`, manual `tests/sibling/CLAUDE.md`), all
nine corpora against the committed column, in place of the hand before/after
seed run.

### The narrow figure and the widened one (#602)

The first complete scoreboard, run 41294262955 at `ab155018` (2026-11-01,
artifact 13083854460), was measured without the corpus: the conformance suites
skipped in every baseline and every mutant, so its scores (the sixteen gate-path
files below 80 and their 517 survivors, #603; the floors table on #602) are the
**narrow** figure. The **widened** figure is the first dispatch after #602's
landing, the same selection with the corpus read. Floors are set from the
widened figure, never the narrow one, and the census record carries both
side by side, so a moved score says it moved because the corpus caught what the
narrow suites did not. The widened figure is run 41327640129 at `b8d0a008`
(2026-11-01 16:41Z): ten gate-path files moved (`spend/bitwise.rs` 36.36% to
85.71%, `merkle_path.rs` 53.93% to 71.91%, `spend/splice.rs` 77.67% to 82.04%
among them), none elsewhere; the floors and the record are below
("The floors (#602)").

The local witness on one file (`src/script/not_judged.rs`, three viable
mutants, the script surface's selection, cargo-mutants 27.1.0, macOS, 2026-11-01).
libtest captures a passing test's output, so neither the suite's `SKIP` line nor
its summary line reaches `mutants.out/log/`; the logs show the corpus by the
`conformance_scripts` binary's time, and a corpus that cannot be read shows it
by failing the baseline:

| Reading | `conformance_scripts` in the baseline's log | Caught | Missed | Score |
| --- | --- | ---: | ---: | ---: |
| narrow (corpus unset) | 3 passed in 0.00 s (the suites return at the missing `META.json`) | 2 | 1 | 66.67% |
| widened (corpus at `edf6e03`) | 3 passed in 1.44 s (the corpus's 5,116 vectors run) | 2 | 1 | 66.67% |
| broken (the copy at `edf6e03` without `vectors/sdk/scripts/evaluation.json`) | `conformance_scripts_evaluation ... FAILED`: the unmutated baseline fails, no mutant runs | | | |

On this file the corpus changes no outcome: the two `flags_message` mutants are
caught by earlier suites, and the surviving `Display::fmt` replacement is not
observed by the corpus either (`conformance_scripts` judges verdicts and never
names `NotJudgedCause`). The witness shows that the variable reaches the mutants'
test runs (the binary's time in the baseline's and the surviving mutant's log,
and the broken corpus's red baseline) and what the oracle now runs; the score
movement on the other files is the widened dispatch's to measure. Run directly
with `--nocapture`, the suite prints its summary, `total=5116 run=4120
passed=4109 unsupported=959 skipped=37 known_failures=11 failures=0
panics=0`.

## Score and evidence

The **Mutation score floor** job writes the per-file table to the job summary.
The `mutation-summary` artifact holds the same table as Markdown and
`mutation-summary.json`. The `mutants-SURFACE-SHARD-attempt-N` artifacts hold the generated
candidate list, source commit, exact command, outcomes and diffs, N the run's
attempt (`github.run_attempt`). The score job downloads each into a folder of its
own and reads of each shard its highest attempt's artifact alone
(`shard_manifests`, as `timing` and `mutants_record.py` do): a re-run of a shard
is judged by its own record, a shard not re-run keeps its first, and a highest
attempt that holds no record reads as a shard with no evidence, red, with no
earlier attempt standing in. A re-run that uploaded nothing is read by the last
attempt that did: the matrix's one result cannot say which shard ran, and that
record names its commit and whether it finished. Retention is
30 days. They omit `lock.json`, debug logs and arbitrary test output, which can
carry host metadata or test values; since #781 they keep each lone re-run's
`rerun/<n>/outcomes.json` and `line.diff` and no log of any mutant: what a
second timeout's log names (the last test binary's file name, the tests libtest
saw running past a minute) is read into `run.json`'s `named` when the re-run
ends, and the timeout table reads it there (the strength read of #784: the
kept log carried host paths, the full rustc line and the whole libtest output).
Download evidence before retention expires;
on a host of your own, keep it in a folder of its own outside the checkout.

For each file:

```text
viable = caught + missed
score = 100 * caught / viable
pass = 100 * caught >= floor * viable
```

Unviable mutants are reported but excluded from the denominator. A mutant that
timed out in its shard's pass is judged by its lone re-run (above, "What
runs"): caught or missed as it reads there; one that times out again is excluded
from the denominator and listed in the report's timeout table (the file, the
mutant, the shard, both passes' seconds, the method, the test the log names),
each its own row, an environment artefact or a hang read from that test: never
a survivor and never a kill, as cargo-mutants keeps `Timeout` a class apart
(#781, decided on 2026-11-04 15:2xZ: no margin on a floor; the judge,
not the floor, carries a timeout). A file with generated mutants whose every
judged mutant timed out twice (`viable = 0`, at least one timeout row) reads
`UNJUDGED`, never `NO VIABLE MUTANTS` (the compiler's label, below), its
mutants in the timeout table and the file listed by name in the record's census,
so nothing drops in silence (#781, decided on 2026-11-04 16:1xZ). The
rule in one line (decided at 16:2xZ): wherever the night enforces a
number for a file (an explicit `mutation_floors` entry, the 80 of a gate path,
or the 80 a file elsewhere without an entry is held to), a timeout-only file
fails closed, with the one error `floor has no measured file: <file>` and the
Result `FAIL`; `UNJUDGED` and green only where the night claims nothing for the
file and measures it for the record alone. Every file a night judges has such a
number, so a timeout-only file it judges fails; `UNJUDGED` and green is a carried
row's (the night reds no carried figure; a carried row with an explicit entry
still fails on that floor). `TimeoutReRun781` pins the floored, the default and
the gate cases.
Files generating no mutants are listed as `NO MUTANTS`, without a numeric score.
The report's Result column, whole: `PASS`, `FAIL`, `NO MUTANTS`, `NO VIABLE
MUTANTS` (every mutant unviable), `UNJUDGED` (every judged mutant timed out
twice, on a carried row; #781) and `PARTIAL` (a surface of the file incomplete).
The check requires every candidate to have exactly one recognized outcome,
every timeout its lone re-run (the re-run finished, its re-timed baseline
green, the one mutant alone in it, its outcome the one `run.json` records),
one timeout rule across the shards, successful baselines, matching tool versions, matching source commits and
every shard of the plan (`report --plan`; a local replay's `--expected-shards`). Duplicate, missing, corrupt or unfinished evidence fails closed.
The integer comparison avoids accepting a displayed percentage rounded upward.

Evidence from before #781 (the 2026-11-01 and 2026-11-04 runs' artifacts, whose
`run.json` carries no `timeout_rerun` mark and no `rerun/`) is judged under its
own rule, `viable = caught + missed + timeout`, the timeout counted as not
caught: `mutants_record.py write` re-derives `docs/census/mutants-2026-11-04.md`
and `.json` byte for byte from run 41753882105's artifacts, and a carried
record row keeps the denominator it was measured with (`judge` reads the row's
`viable`).

A complete run's record compares a run with the record before it, and the two
may be under different rules. Under the re-run the record says which: the
previous record's survivors are read under its own rule (`previous_survivors`:
a record without `timeout_rule` counted its timeouts as survivors, a marked one
did not; `totals.previous_timeout_rule` names it), and the survivor term's
share of minutes has the timed-out passes and the re-runs' baselines in its
denominator, which a record before #781 has not, so the two shares are not one
measure (the record's legend says so). A record under the old rule is written
as it was.

A file whose generated mutants are all unviable (each replacement refused by
the compiler, so nothing a test can catch; no timeout row) is listed as
`NO VIABLE MUTANTS`,
without a score, when its surface has viable mutants elsewhere; if a surface
has no viable mutant at all, the build is read as broken and every such file
fails (#81's fail-closed intent, kept). `src/wallet/substrates/http_json/answer.rs`
is the one such file in both 2026-11-01 runs: its two mutants replace
`refusal -> Error` and `success -> Result<R, Error>` with `Default::default()`,
and `Error` has no `Default`. A floor cannot be set on such a file.

### The floors (#602)

As decided on 2026-11-01 14:1xZ: 80% caught on
the gate paths (every file of the script, BEEF and Merkle surfaces: `src/script/**`,
`src/transaction/beef*.rs` and the files of `beef/` and `beef_stream/`, the
`src/transaction/merkle_*.rs` files; the last three groups since #705), and elsewhere
(`src/wallet/wire/**`, `src/wallet/substrates/**`, and the identity surface's five floored files since
#907 line 4, its other files at the default 80 since #705) the measured value is
the floor, never lowered,
raised by a landing that raises the score. The floors live in the ratchet's
one record, `docs/ratchets/tree.json`'s `mutation_floors` member (`{"percent": N,
"issue": URL}` per file), which the score job reads from the measured commit
(`nightly_mutants.py report --floors docs/ratchets/tree.json`, the default; the
workflow's former `MUTATION_FLOORS` string is gone) and which
`tools/ratchet/run --check --base <base>` refuses to lower or remove
([RATCHETS.md](RATCHETS.md)). A gate-path file carries no entry (the report
refuses one); a file elsewhere at or above 80 carries none until a raise needs
one. A floor under 80 names its improvement issue. Partial samples cannot
establish or lower a floor; an unexpected failure is investigated, never
ratcheted downward.

The 29 entries are the widened run's scores rounded down (run 41327640129,
written by `.github/scripts/mutants_record.py floors --write`); every file
elsewhere scored the same in both runs, so they equal #602's narrow table.
The record of both runs, every measured file side by side, the gate paths'
survivors by `file:line:column` and the survivors the corpus killed, is
`docs/census/mutants-2026-11-01.md` (and `.json`), written by
`mutants_record.py write` from the artifacts (the commands are in the record).

| Figure | Run | Scoreboard as it ran (80 everywhere) | Under the record's floors |
| --- | --- | --- | --- |
| narrow, no corpus | 41294262955 at `ab155018` | 31 PASS, 46 FAIL, 15 NO MUTANTS | |
| widened, corpus at `edf6e03` | 41327640129 at `b8d0a008` | 33 PASS, 44 FAIL, 15 NO MUTANTS | 62 PASS, 14 FAIL, 15 NO MUTANTS, 1 NO VIABLE MUTANTS |

The fourteen failures are the gate-path files below 80 (548 gate-path
survivors under the widened oracle, 396 of them on those fourteen; 97 of the
narrow run's 643 killed by the corpus, all in the script and BEEF/Merkle
surfaces; two timeouts new to the widened run, both caught in the narrow
one). They stay red until #603's changes land: that is the gate.

The complete run 41753882105 at `2ff81a44` (dispatched 2026-11-04 01:24:50Z,
the corpus at `edf6e03`; its record `docs/census/mutants-2026-11-04.md` and
`.json`, written by `mutants_record.py write --widened <run> --previous
docs/census/mutants-2026-11-01.json`, the one-run form) measured every gate-path
file at or above 80: 80 PASS, 0 FAIL and 5 NO MUTANTS under the floors at
`2ff81a44`, 80 PASS, 0 FAIL, 4 NO MUTANTS and 1 NO VIABLE MUTANTS under its own
(72 PASS and 8 FAIL at 80 everywhere, the eight the floored files below 80), 332
survivors where the widened run left 1,583 (152 on the gate paths, 548 then).
`mutants_record.py floors --write` raised 27 of the 29 entries to its scores
rounded down (`http_json.rs` 50 to 92, `bounds.rs` 68 to 97, `transceiver.rs` 40
to 100 among them) and held two at their figure (`wire/diagnostics.rs` 0,
`wire/processor.rs` 60); no entry was added, and none of the 29 files' source
changed between `2ff81a44` and `4ed58d05`, where the ratchet holds them.

## Incremental nights and the complete run (cut 7)

**The rule** (decided on 2026-11-02): a file's mutation score moves
only when the file or the tests that reach it change. A night therefore
mutates only the files changed since the last complete run, judges them
against their floors, and carries every other file's figure forward from the
record with the run's id and sha named per file. The complete run over every
measured file is once per release that moves the minor version, before any public step of it, its figures and survivors read into the release's record
(decided on 2026-12-02; once per prerelease, at the pin, until then), and by
hand, never nightly, never weekly, never before a patch. The fuzz targets keep a fixed small
budget each; the bench is weekly.

**The reach rule** (`nightly_mutants.py plan`, `reach`). The changed paths are
`git diff --name-only --no-renames <complete run's sha>..<pin>`; each maps to
the measured files it re-measures, and the plan prints why:

A **measured file** is one a surface's glob names that is not test-only. A
**test-only** file (`is_test_only`) opens with `#![cfg(test)]` before its first
item, or is named `tests.rs` or `*_tests.rs`: cargo-mutants generates no mutant
in a `#[cfg(test)]` module, so such a file has no shard, no carried figure and no scoreboard row
(thirteen under the globs at `84a01d2a`, `spend/tests.rs`, `flag_tests.rs` and
the `*_603_tests.rs` among them; 82 measured files, not 95). The files a
test-only file **tests** (`tested_by`) are its directory's measured files and
the module that declares it (its `mod` line, or a `#[path]` naming it, in a
sibling, the directory's `mod.rs` or the parent's `<dir>.rs`).

| Changed path | Re-measures | Why |
| --- | --- | --- |
| a measured file under `src/<m>/` | itself, and (the callee rule) every measured file whose text names `<m>` by a `crate::<m>` path or inside a `use crate::{...}` group, one level, its own module's included | its own mutants, and the code that calls its module |
| `tests/<name>.rs` in a file's selection, at the head or at the complete run's sha | the measured files its row names (`tests/rows/<name>.md`; the `## Files` table of `tests/CLAUDE.md` at a commit older than the rows' move), within the files whose selection runs it, a test-only file it names counting as the files that file tests; a row naming a module (`src/<m>/`, `` `<m>::` ``), every measured file of the module; no row, or a row naming neither, every file whose selection runs it (#685: the selection read with the binary's text and row at both commits) | a test reaches the files it tests |
| `tests/<name>.rs` deleted | the same, judged by the base: the files whose selection held it at the complete run's sha (its text's `bsv_rs::` paths and its row at that sha: `tests/rows/`, or the table `tests/CLAUDE.md` held, `base_rows_text`) | the mutants it killed are measured again without it |
| `tests/<name>.rs` in no selection (a cost check, a binary run apart, one naming no module) | nothing | it never runs against a mutant, so no score can move |
| a row file `tests/rows/<stem>.md` (and `tests/CLAUDE.md`, which held the rows until they moved one a file) | for each binary whose row changed, the files whose selection the change moves: those its row's modules at the head select and those at the base do not, or the reverse (#685) | a row's modules decide a binary's selection; a row whose words change and whose modules do not moves nothing |
| a `.rs` file elsewhere under `tests/` (`support/`, `chain_vectors/`, ...) | what the sources that compile it in reach, followed through: a `#[path]` or `include!` string resolving to it, or the `mod` line of its parent module (`mod binary;` in `support/fixtures/mod.rs`); compiled in by none, nothing | a support module reaches a mutant only through the test that includes it; a bare word (`fixtures`, `binary`) in a source is not an inclusion |
| any other file under `tests/` (`vectors/`, `fixtures/`, `support/*.mjs`, ...) | what the compiled sources naming it reach, followed through: its name whole in a source's text (`vectors/sighash.json`, not `tx-sequence-zero-sighash.json`), or its directory's path when that is two or more deep under `tests/` (`fixtures/wire/`, read through `format!("{}/tests/fixtures/wire/{call}.json")`); named by none, nothing | a vector reaches a mutant only through the test that reads it; a recorder (`.mjs`, `.lean`) is never compiled; a one-deep directory (`vectors/`) is every vector's, so it names none |
| a test-only source under `src/` | the files it tests (never their callers) | its tests run against those files' mutants; it compiles into no caller |
| a source under `src/<m>/` that is neither measured nor test-only | every measured file of `src/<m>/`, and (the callee rule, `CALLEE_RULE`, `callers`) every measured file whose text names `<m>` by a `crate::<m>` path or inside a `use crate::{...}` group, one level | the module's code, and the code that calls it |
| `src/lib.rs`, `src/error.rs` | everything | the crate root (the unit-test skips are read from it) and the one `Error` every module returns |
| `Cargo.toml`, `Cargo.lock`, `build.rs`, `.cargo/*` but `mutants.toml` and `mutants.d/` | everything | a dependency, feature, profile or build change reaches every file that uses it |
| `.cargo/mutants.toml`, `.cargo/mutants.d/<source-stem>.toml` | the files the added or removed `exclude_re` entries name (`^src/...\.rs:`), both sides read assembled (`assembled_at` for the complete run's commit, in the form that commit holds, so the entries' move into the folder re-measures nothing); any other setting, or an entry naming no file, everything | an exclusion moves its file's candidates alone |
| `.github/workflows/nightly.yml`, `.github/scripts/nightly_mutants.py`, `.github/scripts/affected_tests.py`, `.github/scripts/mutants_entries.py`, `.github/scripts/test-runner-memory-ceiling.sh` | everything | the jobs, toolchain, corpus pin, selection (since #685 read through `affected_tests.py`), the assembly of the configuration the tool is given (`mutants_entries.py`, since the entries live in `.cargo/mutants.d/`), skips, score and the ceiling that decides a runaway mutant |
| `docs/`, any other `.md` | nothing | never compiled |
| anything else (`fuzz/`, `benches/`, `examples/`, `tools/`, other workflows, the scripts' own tests) | nothing | no selection compiles it |

A path that reaches everything makes the night a complete run (`why_complete`
names it). The two risks scored: a dependency bump re-measures
everything (`Cargo.toml`; the library commits no `Cargo.lock`, so a night
builds the complete run's own lockfile, kept in the record, and a crate
released since cannot move a carried figure's oracle unseen), and a test
change re-measures the files it reaches (the rows above). The literal rule
(any change under `tests/support/` or `tests/vectors/` re-measures
everything) would have made eight of the last ten beta commits a complete
run, because each #603 and #6xx landing adds a recorder and a vector; the
table follows those files to what reads them instead. At `84a01d2a` a change
to any of `tests/support/fixtures/*` reaches the wire surface's 15 files
(through `wallet_wire_cross_sdk_tests`), `tests/vectors/sighash.json` 55 (the
script surface's 40 through `sighash_tests`, the wire's 15 through
`support/fixtures/binary.rs`), a wire fixture the wire's 15; under cut 7's
word match the two first were complete runs and the third nothing.

**The callee rule's cost** (PR #666's fold; one function, `callers`, behind
`CALLEE_RULE`, so a fold can switch it off or narrow it). As decided
(2026-11-03 00:1xZ): a changed module re-measures every measured file that
names it, so since PR #666's second fold the rule reaches from every changed
source under `src/<m>/`, measured or not, where the fold applied it to an
unmeasured source alone. At `84a01d2a` the
measured files calling `crate::primitives` are 39 of 82, `crate::transaction`
7, `crate::block` 4. A `primitives` change re-measures the 39 in 16 shards of
the complete run's 20. On `origin/beta` from 2026-10-03 to 2026-11-02, 25 of
1,033 commits changed `src/primitives/` (12 of the 25 days with a commit; 2 of
the last 50 commits), 36 changed `primitives` or `block`, and 9 changed
nothing compiled but those two. Beta's last ten commits each planned alone:
29 shards over the eight incremental ones under cut 7, 34 under the fold (each
BEEF or Merkle landing adds the 5 substrates files that call
`crate::transaction`; `script-c` grows from 3 files to 15, its row naming a
test-only file), 46 under the second fold (`script-a` 40 files in 11 shards to
43 in 14, the three BEEF files naming `crate::script`; `script-c` 15 in 5 to
40 in 14, the measured `src/script/` files it changes reaching the 22 script
files and the three BEEF files that name `crate::script`). An edit to the
measured `src/transaction/beef.rs` alone re-measures 7 files in 2 shards (it,
`beef_tx.rs` and the five substrates callers), one to
`src/script/spend/flow.rs` 29 in 10.

**The count per night** (`callee_added`, as decided: the record names
per night how many files the cure added). The plan's JSON carries
`callee_rule` (the switch's value) and `callee_added`, the sorted names of the
files the rule reached that no other row of the table reached (the reach run
again with the rule off, the difference); a complete run carries an empty list.
The record's `runs[]` entry carries the count under the run's `run_id` and
`commit`; the scoreboard's header prints it beside the mode ("The callee rule
added 5 files tonight (incremental): ..." with the names; "added 0 files
tonight (complete: every file measured)"; "The callee rule is off" when
`CALLEE_RULE` is). On the sample: `ffff16d0..84a01d2a` adds 5 (the substrates
callers of `crate::transaction`), `script-a` 3, `script-c` 25, the
`primitives/hash.rs` probe 39 (every file it plans), a documentation night 0.

**What is still carried that could move.** A callee two levels down: a change
in `primitives` read only through `transaction` by a measured file reaches the
files that name `crate::primitives`, not the ones that reach it through
`transaction`. (A callee that is itself measured was in this list until the
second fold: the rule now reaches from a changed measured file too.) A caller that names its callee by no `crate::` path in its own text: a
`super::super::<m>` path, `bsv_rs::<m>`, or a macro defined in another
module expanding `$crate::<m>` (none at `84a01d2a` in the measured files; an
alias, `use crate::primitives as p;`, and a `$crate::<m>` in the file's own
macro are read). A test-only file's tests reaching past its directory (the
interpreter's `spend/tests.rs` drives `crate::script` from `spend/`). A file a
source reads through a path built from one-deep pieces (`vectors/` and a name
computed at run time). A test outside a file's selection that kills its mutant
(the oracle is `--lib` plus the selection; such a kill is never counted): since
#685 the selection is the direct reading (a crate-private module's file, the
callers' level, #1752), so this is a binary reaching the file only through
another module (a caller's binary driving it through `transaction`
or `wallet`, the direct rule leaves out by the decision on the cost) or
through no module path (a source-text reader). The toolchain: the nightly runs the unpinned `stable`, so a
compiler release between the complete run and a night can move a figure no
path in the diff reaches. Each lasts until the next complete run.

**The record.** A run artifact, `mutation-record` (`record.json` and the
`Cargo.lock` every shard built), never a commit: a committed file needs the
workflow's write permission on the line and would race the sequencer; an
artifact needs neither. The source job finds the newest unexpired
`mutation-record` of the line whose run measured an ancestor of the pin
(`nightly_mutants.py latest-record`, through `gh api
repos/Calhooon/bsv-rs/actions/artifacts?name=mutation-record`); none, and the
night runs complete. Each run uploads the whole merged record for 90 days, the
longest GitHub keeps one, so the chain lives while a run lands inside each 90
days. Its shape:

```json
{
  "schema_version": 1,
  "commit": "<this run's pin>",
  "complete_run": {"run_id": "...", "commit": "<sha>", "lockfile_sha256": "..."},
  "runs": [{"run_id": "...", "commit": "<sha>", "mode": "complete", "files": 82,
            "callee_added": 0}, "..."],
  "lockfile_sha256": "...",
  "files": {
    "src/transaction/beef.rs": {
      "surface": "beef", "generated": 0, "caught": 0, "missed": 0, "timeout": 0,
      "unviable": 0, "viable": 0, "score_percent": 0.0, "no_viable": false,
      "provenance": "night", "run_id": "...", "commit": "<sha>"
    }
  }
}
```

`provenance` is `night` for a file this run measured and `carried` for one it
took from the record, whose `run_id` and `commit` name the run that measured
it. A run whose evidence is incomplete (a missing shard, a failed baseline)
writes no record; a run whose floors fail writes one (the figures are
measured). The floors stay in `docs/ratchets/tree.json`, the ratchet's one record.

**The scoreboard.** `report --plan` judges the night's files against their
floors as before and lists every carried figure with its provenance
(`carried: run <id> at <sha>`) and the complete run it carries from, and its
header names how many files the callee rule added tonight, and which. A carried
figure below its floor is a finding with its run named, listed under the
table, never a new failure of the night.

**The modes and the dispatch lines.**

```sh
# The night (by hand in the one daily slot, 07:00Z; 00:00Z retired 2026-11-03): the reach rule's files, the rest carried.
gh workflow run nightly.yml --ref main
# The complete run (the day's one dispatch in the 01:00Z slot from the chain of 2026-11-05 on, the window's start, so the whole run fits at fourteen by the record's minutes; decided on 2026-11-04 18:2xZ; 07:00Z until the beta.7 cut; the incremental night keeps 07:00Z): for a release that moves the minor version, before any public step of it (RELEASING.md step 3, decided on 2026-12-02; at each prerelease pin until then), after a measured cap change, by hand.
gh workflow run nightly.yml --ref main -f mode=complete
# One surface of the complete run alone (here the BEEF surface, at most 20 slots): its files in the shards the plan derives, judged against their floors, recorded nowhere; no fuzz target, no full-set dispatch, no bench.
gh workflow run nightly.yml --ref main -f mode=complete -f surface=beef -f heavy_max_parallel=20
# The Sunday night: the night, then the bench, then main's full set (#683).
gh workflow run nightly.yml --ref main -f weekly=true
# The fuzz alone (once a day on the line, and on each release head before its tag): every fuzz target, its budget each; no mutant, no bench, no full set.
gh workflow run nightly.yml --ref main -f fuzz_only=true
gh workflow run nightly.yml --ref main -f fuzz_only=true -f commit=<the release's commit>
```

### A complete run's shards from measured minutes (the six-hour finding of #705)

The complete run of 2026-12-02 (run 46809018009, `beta` at `e83693d1`) did not
finish: of the script surface's nine shards four (2, 4, 5 and 8 of 9) ran into
the hosted runner's six hours and were cancelled, and one more ended at 5 h 59
min. The nine came from a one-pass rate; under #705's two stages a script shard's
stage one took 60 to 109 minutes on its 284 mutants and its 63 to 76 survivors
then ran the whole set at 2.0 to 3.5 minutes each, 127 to 232 minutes more
(`docs/lanes/fix-mutants-6h.md` holds the figures).

The rule since: a complete run's longest shard is expected to end inside
`SHARD_BOUND_MINUTES`, 240, two thirds of the runner's 360, the third left for a
slower runner (one runner of that run took 1.8 times another's stage-two minutes
a survivor) and for a surface grown since its measurement. Each surface's count
is the fewest shards whose largest share of its mutants, at the slowest measured
minutes a mutant plus the largest measured fixed minutes a shard (the setup, the
baselines, the lone re-runs), fits the bound. The measurement is the newest in
`docs/census/` per surface: a complete run's record (`mutants-*.json`, its
`shards`) or, for a run that did not complete, the shard minutes `nightly_mutants.py
timing` reads from its artifacts and jobs (`shard-minutes-*.json`): each shard's
own mutants alone (another shard's `StructField` mutant on one of its lines left
out, as the judge reads a pass), its job found under the tail's name too, and a
shard the runner stopped read for all its mutants: one stopped inside stage one
at the rate of the mutants it judged, its stage two then projected; one stopped
before or inside its stage two at its survivors times its surface's slowest
stage-two minutes a survivor among the shards that ended, or the minutes it
reached when they are more (#705's review; `docs/census/shard-minutes-2026-12-02.json`
was read again from the run's artifacts by that rule: one other shard's mutant
left each script shard, shard 5/9 projected at 240.3 minutes of stage two, no
count moved). A surface measured only under one pass is scaled by the largest
growth from one pass to two stages measured on a surface with both (1.70 on the
2026-12-02 figures, the script surface's), and a surface with no measurement
reads its two-part estimate a mutant (`two_part_minutes_per_mutant` at
`ESTIMATE_TARGETS`) scaled by the same growth. A surface's mutants are the larger
of its measurement's and its set's listing on the tree (`SET_MUTANTS`, `cargo
mutants --list` over the surface's globs and features, recounted when a set
moves), so a set that grew since its measurement takes the shards its listing
needs. On those figures: script 2,556 mutants at 1.315 minutes and 50.8 fixed,
eighteen shards of at most 142, 237.5 minutes; BEEF 1,449 listed (765 measured)
at 0.714 and 45.4 fixed, six (218.1); Merkle 175 listed (87 measured), one
(103.2); wire seven (225.0, one pass times 1.70); substrates 1,162 listed,
seventeen (238.9, the same); identity 981 listed at 1.534 by the estimate, eight
(239.5). Fifty-seven shards, 13,239 shard-minutes at the expected longest. A tree
with no two-stage measurement plans each surface's count from its set as it stands
(`complete_shards`, the end of "The split" below), and one whose two-stage shards all
were stopped is refused by name (no fixed minutes to plan from).

A shard never runs to the runner's limit: the mutants job's `timeout-minutes` is
345 (120 under a probe), and the run step's `--deadline-minutes 315` stops the
shard ahead of it: it stops the pass in progress (an interrupt to cargo-mutants, which puts
back a source it mutates in place and ends its tests, then after two minutes a kill
of the pass's whole session, so no test it started runs on into the package step)
and writes `run.json` with `exit_code` 124
and `incomplete: {"by": "time", "deadline_minutes": 315, "reached_in": <the pass>}`,
the passes that ended kept; the package and upload steps run after it. The judge
reads such a shard as incomplete by time, naming the pass, never as a pass, and
its surface has no complete figure: a missing or unfinished shard fails closed as
before. Each complete run whose record lands in `docs/census/` refreshes the
measurement, so the counts follow the suite.

### The plan refuses a shard past its bound (#1183)

A complete run's plan refuses itself, before any shard starts, when the longest
shard of its matrix is estimated past `SHARD_BOUND_MINUTES`, 240: `plan` exits
non-zero with one sentence naming the shard, its estimated minutes and the bound
(`refuse_shard_past_bound`), so no runner is spent on a shard the plan itself
expects to reach the run step's stop. Each shard's estimate is the plan's own,
`estimated_minutes` in `plan.json`'s matrix: the derived count's longest shard
(above), or, on a tree with no two-stage measurement, the surface's minutes over
the count `complete_shards` gives, which is raised only past
`SHARD_CEILING_MINUTES`, 300, and so could plan a shard of up to 300 minutes. The
bound is the one the counts are derived under, not the job's 345 nor the step's
315: those stand above it for a slower runner, and a shard planned past 240 has
spent that margin before it starts. A night and a probe are no complete run and
are planned by their own caps. The refusal reads the estimate and nothing else:
the complete run of 2026-12-14 (run 49339916726, the numbers surface alone in
fourteen shards) planned each shard at 224.9 minutes and would have been
admitted; two of its shards (2 and 12 of 14) ran to the step's stop, their jobs
at 316.9 and 316.8 minutes, in lone re-runs past the two the plan reserved, which
the reserve has counted since (`RERUN_RESERVE`, the most re-runs a measured shard
ended), and the same surface in twenty-six shards passed (run 49446869930).

### The BEEF surface's shards from that run's own minutes (run 46886154726)

The complete run of 2026-12-02 on `beta` at `6d0e5577` (run 46886154726, the
fifty-seven shards above) stands for five of its six surfaces. Of the six BEEF
shards two ended past the 240-minute bound (246.2 and 293.1 minutes a job; the
others 167.3, 197.8 and 234.6) and a third, shard 5/6, ended its two stages after
299 minutes and reached its 315-minute deadline inside the lone re-run of one timed-out mutant, so
its record was incomplete by time and every BEEF file read PARTIAL.

What the plan assumed, and where it was wrong: 0.714 minutes a mutant, the slowest
BEEF shard of run 46809018009, measured on the three `beef*.rs` files alone (765
mutants, 2 to 6 stage-one survivors a shard), applied to the 1,449 mutants the set
lists since the split files came in. The split files do not cost what those three
cost: the run's shards had 27 to 39 stage-one survivors each (197 in all, 51 of them
survivors of the whole set), and each survivor of stage one runs the surface's whole
set in stage two, 2.0 minutes when caught there and 5.7 when not. Stage two took
577 of the surface's 1,297 mutant-minutes where it had taken 48 of 486. By file,
minutes a mutant: `beef_stream/budget.rs` 3.48, `beef/link_budget.rs` and
`beef/merge_graph.rs` 2.97, `beef/signing.rs` 2.34, `beef_stream/deferred.rs` 1.98
(153 mutants, 302 minutes, the most of any file but `beef_stream.rs`'s 284 for its
508 mutants at 0.56). The slowest shard ran 1.157 minutes a mutant, not 0.714.

The two timeouts, both in stage one at BEEF's 300-second minimum (a stage-one
baseline's tests ran 26 and 76 seconds in the two passes): `src/transaction/beef_stream.rs:1320:9`
(`replace BeefDecoder::on_run_done with ()`, shard 4/6: 5.4 minutes in its pass,
then its lone re-run, 6.6 minutes of the whole set's baseline and 14.5 to the
re-timed limit of 807 seconds, a timeout again: 26.5 minutes for one mutant) and
`src/transaction/beef/link.rs:529:28` (`replace += with *= in
Beef::add_input_proof`, shard 5/6: 5.2 minutes in its pass, its re-run cut by the
deadline).

The mend, from those minutes (`docs/census/shard-minutes-2026-12-02b.json`, the
run's shard minutes as `timing` reads them, the newest measurement of every
surface): **eleven BEEF shards** of at most 132 mutants, each expected to end
inside 232.8 minutes (132 mutants at 1.157, 152.7; 24.1 fixed; 56.0 reserved for
two lone re-runs; 231.7 for a shard of 131); at the run's mean rate (0.90
minutes a mutant, 20 fixed) a shard takes about 138 minutes. Every surface is
counted from the same run: script twenty-four (237.9), BEEF eleven (232.8), Merkle
two (182.4), wire four (200.3), substrates fourteen (239.3), identity four (204.3):
fifty-nine shards, 13,604 shard-minutes at the expected longest.

On the listing of v0.9.0 (`SET_MUTANTS` recounted at `2183a04e`: BEEF 1,511, Merkle
222, identity 995 listed over the 1,446, 175 and 981 that run measured; script,
wire and substrates list fewer than it measured and keep its figures) the counts
do not move and three expected longest shards do: BEEF eleven of at most 138
mutants, 239.7 minutes (159.6 of mutants, 24.1 fixed, 56.0 reserved), Merkle two
(211.0), identity four (206.4): fifty-nine shards, 13,745 shard-minutes at the
expected longest. The BEEF surface is 0.3 minutes inside the 240-minute bound: at
1,519 listed mutants, eight more, it takes a twelfth shard (`shards_within`). It
took it when the index's held counts (`beef_stream/held.rs`, #91) joined the set,
32 more listed: twelve BEEF shards of at most 129 mutants, 229.3 minutes. The
readers' element memory bound (`beef_stream/memory_budget.rs`, #91) joined it with
69 more listed (1,612): twelve still, of at most 135 mutants, 236.3 minutes.

**A mutant that times out does not eat a shard.** One mutant's cost is bounded by
the limits it is judged under: its pass's limit, then in its lone re-run (#781) the
whole set's baseline re-timed and the limit over it, 1 + `TEST_TIMEOUT_MULTIPLIER`
whole-set baselines in all. Those limits did not move. What moved is the plan: each
shard's bound now holds `RERUN_RESERVE`, two, such re-runs at its surface's slowest
measured whole-set baseline (BEEF: 7.0 minutes, 28.0 a re-run), and a shard's fixed
minutes are read without the re-runs it happened to meet (`timing` writes each
shard's `reruns`, `rerun_minutes` and `whole_set_baseline_minutes`). Two is the most
any of that run's 57 shards met (17 timeouts in all; each of the 16 re-runs that
ended timed out again), and two is the floor: a surface whose measured shards ended
more holds the most one of them ended (`surface_measure`'s `reruns`). The numbers
surface's complete run of 2026-12-14 (run 49339916726, fourteen shards planned with
two held) met 46 stage-one timeouts, a shard ended six lone re-runs and two shards
reached their deadline inside theirs; from its minutes
(`docs/census/shard-minutes-2026-12-14b.json`: 2.101 minutes a mutant on the slowest
shard, 11.6 a re-run) the surface takes twenty-six shards of at most 76 mutants,
237.7 minutes (159.7 of mutants, 8.4 fixed, 69.6 held for six re-runs). A third
timeout in the slowest planned shard of the other surfaces still ends
inside the 315-minute deadline (`test_one_more_re_run_than_the_reserve_still_ends_
before_the_deadline`). No timeout or multiplier was lowered, because a lower limit
is the one change here that could hide a survivor: a mutant that passes every test
slowly would be read as a timeout row, outside the score's denominator. The
slowest of the 248 passes a BEEF mutant survived ran 1.07 times its baseline, so a
tighter re-run limit would have moved no verdict of that run; it is not taken on
one run's evidence.

**One surface alone.** The dispatch input `surface` (with `mode=complete`) runs one
surface of the complete run in the shards the plan derives for it: the plan
filters its files, shards and test sets to the surface (`plan.json` carries
`surface`), the score job judges those files against their floors (the BEEF
surface's 80 percent) and requires every planned shard, and nothing else runs: no
fuzz target, no full-set dispatch, no bench. It writes no `mutation-record`: a
record holds every measured file and a night carries from it, so one surface's
figures stand alone in their run's scoreboard (`mutation-summary`) and are read
beside the other surfaces' run, each with its own commit; the judge does not join
two runs, since it requires one source commit. A surface named with the
incremental mode or with a probe input, or a name that is no surface, is refused
by the plan. Without the input the complete run is unchanged.

The plan assumes the account's sixty concurrent jobs and the figures of 2026-12-02
(forty inside this crate's window, twenty after it and outside it). Dispatched at
01:00Z the fifty-nine shards are two waves of forty and nineteen, projected to end
by 08:59Z (08:57Z until the recount at v0.9.0), about 8.0 hours, whole inside the
window; dispatched at 01:02Z or later the second wave is projected past 09:00Z and
its nineteen shards are the tail at twenty (01:03Z until the recount); at 01:30Z the second wave is
projected at 09:29Z, so its nineteen shards are the tail at twenty, about 8.0
hours as well; by day (14:00Z) three waves at twenty, about 11.9 hours. The BEEF
surface alone is eleven shards in one wave, about 4.0 hours. (At the account's
twenty slots the fifty-seven shards were projected at about 27.8 hours at
fourteen and 19.9 with `heavy_max_parallel=20`; before the
split files came in the forty-seven were 23 and 15.5 hours.) Each
surface's shards are contiguous in the matrix, so a run stopped between waves
leaves at most one surface partly measured. The projection reads every shard at
its surface's expected longest; a typical shard ends sooner.

A complete run was twenty shards (cut 5; twenty-three since
#703's second fold, below), at most six at a
time since the runner cap of 10:0xZ 2026-11-03 (fourteen from
06:2xZ, one wave of twenty before; `docs/lanes/ci-speed-7.md`, "The fleet's
runner cap"), dispatched in the 01:00Z slot from 2026-11-05 on (07:00Z until the beta.7 cut), alone (the CLI's 17:00Z,
the toolbox's 18:00Z): the
measured minutes of run 41347058507 (script 130 per 515 mutants, BEEF 37 per
187, Merkle 3 per 25, wire 19.5 per 198, substrates 36.5 per 286; 901
shard-minutes) shared out by the largest remainder, about 47, 50, 11, 39 and
49 minutes per shard, so each wave ends within the hour (four waves on six
slots, about 3h07m replayed, where the surfaces-by-four matrix at six took
3h12m).

**The cost of #685's selection** (`docs/lanes/fix-685.md`). A mutant rebuilds and
links every target of its shard, and a survivor runs them all: run 41347058507's
rates against their selections (script 0.25 minutes a mutant at 32 targets, wire
0.10 at 3) give about 0.005 minutes a target (`MINUTES_PER_TARGET`), which one
host's rebuild after a one-line change in `multisig.rs` matches (13 s for the
script surface's former 45 targets, 63 s for 221, two jobs). The run's reading
is the direct one (decided on 2026-11-03 16:1xZ: 136, 104 and 134
targets at `f7ea87ae`, `ESTIMATE_TARGETS`; 138, 107 and 131 since #706's rows,
the estimate not recomputed): by those rates about 0.77, 0.70, 0.63, 0.76 and 0.79 minutes a mutant
for the five surfaces, 1,585, 520, 63, 599 and 902 shard-minutes, 3,669 in all
where the rates gave 903 (4.1 times). The slope is a line through two points
(script and wire) that the other three surfaces miss (BEEF 0.20 minutes a mutant
at 5 targets, Merkle 0.12 at 3, substrates 0.13 at 2), not a validated rate; the
box's `multisig.rs` run measured 0.845 minutes a mutant where it gives 0.77. The
slope averages the record's survivors, and a survivor runs every target: read in
two parts instead (0.28 s a target to rebuild, 0.64 s a target to run a
survivor's whole set, both on one host; each surface's survivor share from run
41347058507, the substrates' 84 percent the largest), about 5,717 shard-minutes
(script 1,880, BEEF 693, Merkle 90, wire 852, substrates 2,203).

The split (#703's second fold, `complete_split`): the record's own method, the
twenty shared out by the slope's estimate (floors, one shard at least, then the
largest remainders), run over the direct reading's sets on the fold's tip
(`ESTIMATE_TARGETS`, 2026-11-03 at `f7ea87ae`), gives eight, three, one, three and
five; then a ceiling, no shard's two-part estimate past 300 minutes (the job's 360,
GitHub's six-hour cap on a hosted job, with a margin;
`SHARD_CEILING_MINUTES`): each surface takes the method's count or its two-part
minutes over 300 rounded up, whichever is more (seven, three, one, three and
eight), so eight, three, one, three and eight, twenty-three shards. A shard is
about 198, 173, 63, 200 and 113 minutes by the slope (the longest wire's 200) and
235, 231, 90, 284 and 275 in two parts (the longest wire's 284); replayed in the
matrix's order at six slots, about 11h24m by the slope and 17h05m in two parts
(10h12m and 15h53m if perfectly packed), past the 187-minute replay of the fixed
lists (run 41579707627's shard times at six, 3h07m; 3h02m by the same model): the
complete run does not fit the 07:00Z slot alone. `tests` pins the split (the
method recomputed from the constants, with `SLOPE_RAISED`'s raise over it since
#705's fold), the ceiling (every surface's two-part
minutes over its shards under 300) and every complete shard under `JOB_MINUTES`
by the slope. The fold before kept the callers' level's nine, three, one, three
and four, which the method does not give over 3,669: its substrates shards were
226 minutes by the slope and 551 in two parts, past 360, its replay 12h55m and
20h52m. A night scales the same way (its shards at 45 minutes each, at most the
complete count). The estimate leaves out each shard's setup (about 3 minutes).

Where the tree holds no measurement for a surface, its complete count is no longer a
fixed figure: `complete_shards` reads it from the surface's set as it stands,
`COMPLETE_SHARDS` (the split above, with `SLOPE_RAISED`'s raise) at least, raised
until neither the slope estimate nor the two-part estimate of a shard passes
`SHARD_CEILING_MINUTES`. Each surface reads its own set alone, so a run of one
surface takes the whole run's count, and a test binary added to a set raises its
surface's count where the estimate needs it, never a shard to the job's 360 minutes.
`tests` holds every shard under the ceiling over the sets as they stand and with twenty
more binaries in each. `COMPLETE_SHARDS` stays the night's cap on its shards.

The 07:00Z complete run at six slots under this split is expected to take about
11h24m by the slope or about 17h05m in two parts (the two-part reading likely an
upper bound, its 0.64 s a target the Studio's); neither is measured on a runner,
that run measures them, and the cost falls as the kill changes (#681) close
survivors. The 07:00Z complete run of 2026-11-04 is checkpointed at 12:00Z (decided
on 2026-11-03 17:1xZ): the shards' measured rate projects the whole run; a
projection past twelve hours of six slots cancels the run (`gh run cancel`), the
record keeping the measured per-mutant rate per surface as the figure that
settles the slope, and the retry goes to the weekend slot (2026-11-08 07:00Z)
after the survivor-term row #705 lands; a projection under twelve hours lets it
run to the end, and the record carries the figure.

**The measured complete run** (41753882105 at `2ff81a44`, the record
`docs/census/mutants-2026-11-04.md`, its shard table and survivor term). It
ran to the end: dispatched 01:24:50Z, the last shard ended 14:59:33Z and the
score job 14:59:46Z, 13h35m for the mutation part at six slots, past the twelve
hours the checkpoint named and inside the two-part 17h05m. The checkpoint ran
under the bound rule of 2026-11-04 in place of the twelve-hour cancel:
at 12:00Z the shards' mean rate projected the end before 15:00Z, the bound was
set at the longest measured end plus thirty minutes, and the run was not
cancelled; the shards ended 14:59:33Z, inside it (the record's producing run,
`mutants_record.py write --checkpoint`). Its 23 shards took 4,438 job-minutes
over 4,902 mutants (1.21 times the slope's 3,669, 0.78 of the two-part 5,717):
script 1,538 at 0.71 minutes a mutant (the slope's 0.77), BEEF 421 at 0.56
(0.70), Merkle 36 at 0.37 (0.63), wire 632 at 0.79 (0.76), substrates 1,811 at
1.57 (0.79); the longest shard wire 2/3 at 245 minutes, every shard under the
300-minute ceiling. The survivor term (#705): measured by each mutant's phases,
the 332 survivors took 779 minutes and the 4,136 kills 3,496 (17.8 percent of
4,369 minutes; 2.35 minutes a survivor against 0.85 a kill), the survivors'
share 16.7 percent of the script surface's minutes, 4.8 BEEF, 4.1 Merkle, 9.7
wire and 24.9 substrates: the kills, most of the viable mutants, carry the run,
where #705's row read the survivors as its cost. The two stages (#705, "What
runs") cut the kills' term, not the survivors'.

The branch's reading before the fold, with one level of callers (216, 206 and
166 targets), is superseded; its figures stay as the reason for the fold. It
estimated about 1.17, 1.21, 1.14, 0.92 and 0.95 minutes a mutant, 5,237
shard-minutes (5.8 times 903); shared out as before, its wire and substrates
shards would have passed the job's 360 minutes (362 each), so it re-split the
twenty nine, three, one, three and four, about 268, 300, 115, 242 and 271
minutes a shard, the longest the BEEF shards at 300, and its replay at six slots
was about 17h30m: it no longer fitted the 07:00Z slot alone and held six of the
account's twenty runners through the toolbox's and the CLI's slots. Read in two
parts it was about 8,090 shard-minutes, the BEEF shards about 420 minutes and the
substrates' about 674, and about 24 hours at six. The direct reading is 0.70 of
its 5,237.

One host's measure on `multisig.rs` under the direct reading (47 mutants, 137
binaries): a baseline of 65.5 s; 39 of 47 mutants in 1,977 s (about 0.85
minutes a mutant), 37 caught, one unviable, the one survivor (`108:19`) 34 s
to build and 168 s to test. That baseline ran without the conformance corpus
(the host lacks it; `conformance_scripts` and `conformance_beef` skipped),
which the record's 65 s for the fixed list's 45 targets included; the corpus is
about 1 percent of a baseline (on Linux runner job 125937464890, at `55424846`
with 4,120 vectors run, `conformance_scripts` finished in 0.60 s and
`conformance_beef` in 0.01 s), so it does not explain the two baselines lining
up: the Studio's per-target test cost runs high (macOS's scan of a freshly
linked binary on its opening run, and the load), and the measure is noisy (the
survivor's full run 168 s against the same 137 binaries' 65.5 s baseline).
The cold read of `59eeedcc` on the Studio, with the corpus (4,120 vectors
run, load 5 to 10), measured the direct reading's 137 binaries at 94.5 and
95.2 s on fresh links and 43.6 and 50.2 s warm, the fixed list's 46 at 33.7 s
fresh and 23.6 s warm, the corpus about 0.5 s of either; a survivor costs
0.69 s a target on fresh links (the fold's 0.64) and 0.34 s warm, so the
two-part estimate is about 5,900 shard-minutes fresh or about 4,600 warm,
within a third of the fold's figure; `108:19` Missed at 27 s to build and
99 s to test, two caught mutants at about 27 s plus 3 s each.

Each shard is one job on its own
runner, one mutation worker, under the same `ulimit -v` of 4,000,000 KB through
the runner hook (above): the ceiling is per test binary, so a narrower shard
changes nothing about it. A night's shards are sized by its files' mutants in
the record at those rates (since #685 at the minutes of the night's sets,
`surface_minutes`; each matrix entry carries its `estimated_minutes`), 45 minutes a shard, at most the complete run's
count per surface, at the plan's figure by window (#791; six, the balance rule of 2026-10-26, until then). An empty
plan runs no shard; the score job carries every figure. The bench is the
`weekly` input: the workflow has no schedule, so "weekly" is the dispatcher's
word, and the job dispatches `bench.yml` at the line's tip, after the shards
and the fuzz targets and before main's dispatch, waiting for its own run (#683).

The hermetic pass over survivors: the nightly has no job of that name at
`84a01d2a`; the survivors' evidence is each shard's diffs, so a night's
evidence holds the night's files' survivors alone.

To plan a night by hand (no cargo; the record from a run's artifact):

```sh
python3 .github/scripts/nightly_mutants.py latest-record --line main \
  --commit "$(git rev-parse origin/main)" --dest "$RUN_ROOT/base"
python3 .github/scripts/nightly_mutants.py plan --commit "$(git rev-parse origin/main)" \
  --base-record "$RUN_ROOT/base" --output "$RUN_ROOT/plan.json"
```

## Local replay

Use the pinned tool, set `CARGO_TARGET_DIR` to a dedicated directory outside the checkout,
and put `TMPDIR` on a volume with room for it.
Use a different target directory for each concurrent run. These commands run
all generated mutants for the named file, with the workflow's test selection:

```sh
RUN_ROOT="/absolute/path/to/replays/$(date -u +%Y%m%dT%H%M%SZ)"
# The widened figure (#602): the corpus at the pinned commit, an absolute path.
export BSV_CONFORMANCE_DIR=/absolute/path/to/ts-stack/conformance
python3 .github/scripts/nightly_mutants.py run --surface merkle \
  --output "$RUN_ROOT/merkle"
python3 .github/scripts/nightly_mutants.py run --surface wire \
  --file src/wallet/wire/encoding.rs \
  --output "$RUN_ROOT/encoding"
python3 .github/scripts/nightly_mutants.py report \
  --input "$RUN_ROOT" --output "$RUN_ROOT/scores.json"  # floors: docs/ratchets/tree.json
python3 -B -m unittest discover -s .github/scripts -p 'test_nightly_mutants.py' -v
```

Use a fresh output parent for each experiment: the runner refuses an existing
directory so an interrupted retry cannot inherit old evidence. A local subset's
report omits `--expected-shards`; it
does not establish that the whole schedule passed. A bounded sample can use
`--shard 0/N`, with round-robin selection, but its fraction and untested candidates
belong in the report. Missing shards produce `PARTIAL` rows and fail the score
check even when a sample catches every selected mutant.

## Mutation findings

A surviving mutant becomes a test-gap finding. For a gate path (`src/script/`,
the BEEF and the Merkle surfaces' files), file an issue with the source commit, tool version,
exact command, mutant name and attached diff. Check for an existing issue before
filing. Reduce it to a deterministic regression test that fails with the mutant
and passes on the intended behavior. Judge a suspected behavior error against
the pinned references and the script oracle; a surviving equivalent mutation
still needs an explicit explanation. Keep behavior fixes in their own change.
An issue for a lower floor links its complete per-file counts and the artifact.
The mutation jobs publish evidence for review; they do not create issues or PRs.
The fuzz job files its own crashes (below).

## Fuzz (#82)

**What runs.** One job per target of `fuzz/Cargo.toml` (each pinned to the matrix by `tests/arch_fuzz_targets_dispatched.rs`; their rules are `fuzz/fuzz_targets/CLAUDE.md`), each built with `cargo fuzz build -O --features "$FUZZ_FEATURES"` (`a8` for the targets of the unstable `a8-read-in-place`, #601 step 3, `shipped`, which turns nothing on, for every other) on the pinned nightly (AddressSanitizer, but `-s none` for `fuzz_script_spend_default`, whose 128 MiB budget ASan's resident set takes past the 2,048 MB RSS limit, #398, for `fuzz_script_read_in_place`, two evaluations per mode under the node's 100 MB policy figure, #601 step 3, and for `fuzz_number_engine`, whose divides to three times Newton's threshold ASan's accounting takes past the same limit where a run without it holds under 60 MB, #514 step L5) (`FUZZ_TOOLCHAIN`, `cargo-fuzz` by version) and run for a fixed budget from its checked-in corpus `fuzz/corpus/<target>/` (`-fork=2 -ignore_crashes=1 -max_total_time=$((FUZZ_MINUTES * 60))`): a crash is recorded and the run goes on. The budget is `FUZZ_MINUTES`, 10 minutes per target by default, set by the repository variable `NIGHTLY_FUZZ_MINUTES` (at most 30, under the job's 45-minute timeout); until cut 7 it was an hour (run 41347058507: 19 targets of 60 to 63 minutes each, six at a time, 4h07m of the night). The targets run at the plan's `max_parallel_fuzz`: the shards' figure by window (#791: 14 inside 01:00Z to 09:00Z, 6 outside, the dispatch input over both; a literal 6 until then), six after a tail (#791's fold). Every target runs every night within the budget. Each target is built from source on every run: the job restores and saves no cache, since it needs no saved state between runs (held by the same test).

**The fuzz alone (`fuzz_only`).** The timed fuzz has a run of its own since 2026-12-19, when it left the speed guards (`docs/SPEED-LOOP.md`, item 5): what it judges is the line, not a change, the same targets on the same corpus whichever pair was guarded. `gh workflow run nightly.yml --ref main -f fuzz_only=true` runs this job, every target and its budget, at the dispatched commit (or `-f commit=<sha>`, a commit on the line), and nothing else of the workflow: the `source` job pins the commit and reads the fuzz stage's slots (`nightly_mutants.py fuzz-alone`: the window's figure, or `heavy_max_parallel`) and skips its every later step, and the mutant jobs, the score, the bench and the full-set dispatch are skipped (each `if:` holds `!inputs.fuzz_only`); a dispatch that also names another run's work (`mode: complete`, `weekly`, `surface`, a probe's input, any input but `commit` and `heavy_max_parallel` set from its default) is refused in that step. It is dispatched on the line once a day and on each release head before its tag (`RELEASING.md` step 4), never on a schedule; its concurrency group carries ` fuzz <commit>`, so it neither waits behind a night nor displaces one. Its summary says, a line a target, the runs made (the count of the last stat line the log's filter printed) and whether the target ended clean (libFuzzer exited 0 and wrote no failing input: a file named `crash-`, `oom-`, `timeout-` or `leak-`, the four kinds the guards' step counted; a file of another kind, a slow unit's, is named in the line and fails nothing); a failing input is filed and fails the job, and a libFuzzer exit other than 0 with no input written fails it too with nothing filed, on a night as on this run: the fuzz step ends on `nightly_mutants.py fuzz-verdict`, the speed guards' fuzz rule carried whole, red on a status other than 0 with an input or without one, the target's summary line saying which (`TheFuzzVerdict`). `.github/scripts/test_nightly_mutants.py`'s `TheFuzzAlone` holds that the run covers every target `fuzz/Cargo.toml` builds, that every other job and step is skipped under it (a step that reads a probe's input exempt by its name and its one condition), and that the fuzz step prints its log through the filter and ends on the verdict. Before a change lands, its fuzz targets are judged by the required replay of their stored corpus (`ci.yml`'s `fuzz corpus replay`), not by a timed run.

**Where the results land.**

| What | Where |
|---|---|
| New corpus entries | the artifact `corpus-<target>` (14 days). The repository does not let a workflow open a pull request ("Allow GitHub Actions to create and approve pull requests" is off), so no PR is opened: an artifact is merged by hand (below). A night on which the target wrote a failing input uploads no corpus: a failure's input is not published by a public run. |
| Crash, OOM, timeout and leak inputs | not published: they stay on the runner. A failure's input is not published by a public run, so no artifact holds one, the issue names each by its kind, SHA-256 and length, and the log is printed through a filter that keeps libFuzzer's stat and INFO lines alone (held by `tests/arch_fuzz_no_published_input.rs`) |
| A line a target, its runs made and whether it ended clean; the count of new entries, whether a failure was found, and each failing input's kind, SHA-256, length and target | the job summary |

**What a crash becomes.** An issue, one per target and kind, titled `fuzz: <target>: crash` (or `oom`, `timeout`, `leak`), with the source commit, the toolchain, the cargo-fuzz version, the features and the sanitizer on one line, the count of the files libFuzzer wrote for it (each named by its content), and one line per failing input: its kind, SHA-256, length in bytes and target. Inputs of separate causes are lines of that one issue, not issues of their own. No input, no rendering of one and no report of the target's run on one is in it: a failure's input is not published by a public run. A fork-mode run draws its own seeds, so a failure is found again by running the same target on the same commit with the same toolchain and cargo-fuzz until it stops, and no run's seed promises it; the SHA-256 tells whether an input found is one the issue names. A kind that already has an open issue gets a comment with the night's lines instead. The job then fails, so the night is red until the issue is closed by a fix and its regression test (CLAUDE.md rule 2), never by editing the target. A target may skip one known case while a decision is pending, with the issue's number at the skip (`fuzz_ecies`: #109; `fuzz_auth_messages`: #110). A panic inside the crate is never skipped (#108).

**Merging an artifact.** Download `corpus-<target>` into a scratch directory, then minimize it into the checked-in corpus and commit the result in its own commit:

```bash
cargo +nightly fuzz cmin <target> fuzz/corpus/<target> <scratch>   # keeps the entries that add coverage
# for fuzz_script_cursor, fuzz_script_into_source_bytes and fuzz_script_read_in_place add --features a8 after cmin
du -sh fuzz/corpus                                                  # the checked-in corpora stay under 2 MB in all
```

**Locally.** `cargo +nightly fuzz run <target> fuzz/corpus/<target> -- -max_total_time=600`. On a macOS host whose default SDK's `.tbd` files the linker cannot read (`ld: tapi error: malformed file`), set `SDKROOT` to an older SDK (`/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk`). The seeds are written by `fuzz/corpus-gen` (`cargo run --release --manifest-path fuzz/corpus-gen/Cargo.toml -- --rest <dir>`); rerunning it rewrites its own seeds by name and leaves the merged entries. A merged entry is counted in `tests/fuzz_corpus_regenerates_802.rs` (`KEPT`'s row for its target and `COUNTS`), which holds the checked-in corpus to the generator's output and refuses a seed of no listed family (#802): raise both figures in the merge's commit.

A crash's input stays on the runner and is found again by runs of the target until one stops on it; its
minimized form joins the regression corpus through review, with the deterministic regression test of
the fix. Inputs and logs carry no production keys, account identifiers or
deployment hostnames. Corpus additions are artifacts for review, not automatic
commits.

## Stack alignment

T1: fixed surfaces, shards and time budgets bound the tooling's work. T2: this
workflow changes no proof or verification code. T3: scoped tests and parallel shards
bound turnaround. T4: the floor is explicit integer arithmetic. T5: versioned
source tools, pinned actions and read-only credentials reduce trust. T6: the
workflow, replay command, JSON evidence and score-checker tests are executable.

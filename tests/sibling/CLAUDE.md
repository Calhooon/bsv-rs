# tests/sibling: the node's oracle, this crate's recorded column (#97, S1)

The sibling (`bsv-script-lean`, the bitcoin-sv node's consensus rules as a Lean
definition that runs) judges this crate's script verdicts with its own harness,
`harness/run --impl bsv-rs --spec recorded`. `.github/scripts/sibling_harness.py`
runs that harness against THIS tree (its one `bsv-rs` dependency line rewritten
to a path in a scratch copy, never in the sibling's tree) and judges the run in
two parts, the captain's ruling on Q97.5 under the owner's decision of 2026-11-10:

1. **VERDICTS, the node's.** Every applicable entry's verdict equals the
   sibling's specification column. An unexplained divergence or a message
   outside the sibling's code table fails, named from the corpus's log
   (`UNEXPLAINED <column> <id> ...`). A divergence a row of the sibling's own
   rules table explains (`harness/rules/bsv-rs.json`) fails too, named by its
   row: the owner's ruling of 2026-11-10 is zero divergences from the node, so
   an explained row is refused, never recorded, and a column whose `rules` is
   not empty (or whose `aborts_as_witnesses` is not 0) is refused when it is
   loaded, exit 2 (at the pin `rules` is empty and no entry aborts in every
   corpus). No waiver exists for this part, and the `VERDICTS:` headline counts
   an explained row among its divergences (#853's second fold: it printed `0
   divergences` above a RED line when only rules rows fired). The per-corpus
   counts (`entries`, `agree_mempool`, `agree_block`, `undecided`,
   `aborts_as_witnesses`) are compared with the column too. 73 entries are
   `undecided` at the pin (eras 42, tx 26, gen 5): a pre-Genesis spend or coin,
   which the crate's post-Genesis rule set has no word for
   (`ProtocolEra::at_height` is `None` below Genesis, `ScriptFlags::check`), so
   `run_diff` judges no verdict of theirs against the node; each is held by its
   words in REASONS (`undecided` and the not-applicable reason, under all three
   words), their count by compare, and each entry's `undecided` by `--record` at
   the pin; a pin move may change them (the next stage's guard). The sibling's own `bsv-rs@0.7.0` reason texts (`run_diff`'s
   `recorded_disagree`) are reported and never judged.
2. **REASONS, this crate's words.** `bsvrs_words` (`.github/scripts/sibling_words.rs`,
   dropped into the scratch copy beside `run_diff` and built on the harness's
   own adapter) writes, per entry, this crate's verdict and reason under the
   three words the harness runs: `rec` (the corpus manifest's recorded
   configuration), `spec` (the entry's own word) and `mempool` (the standard
   word). Each is compared with `column.json`'s `words`; a differing entry is
   named with both texts. A pull request that changes a reason on purpose
   re-records the column in the same commit, where a reviewer sees the line
   move; one that changes a reason by accident fails. A reword inside the code
   table that moves no verdict is recorded like any other, the out-of-scope
   prefix `Invalid verification flags: GENESIS is not set` included (the fold's
   re-read: `src/script/spend/mod.rs:511`'s truthy refusal so worded, 4,338 entries, RED on
   REASONS, then written by `--record`): a re-recorded column is a reviewed change of
   words, and the file-class rule of the next stage will hold it beside a crate change in
   the same diff; a reword that moves a verdict is refused by `--record` (an explained row,
   or at the pin the entry's verdict itself). Two changes cannot be
   carried by a pull request here, as the remedy is in the sibling: a new reason
   whose text no prefix of the sibling's code table (`harness/src/bsvrs_codes.rs`,
   `code_of`) matches is a message outside the table, RED on VERDICTS, and
   `--record` refuses it; and a change to a public item the harness's adapter
   builds against (`SpendParams` is built as a struct literal, `harness/src/engine.rs`)
   stops the harness build, exit 2. Each waits on the sibling's change and a pin
   move (a pull request of `tests/sibling/PIN` and the re-recorded column; seen on the review of
   PR #853: `flow.rs:168`'s OP_VERIFY text changed, 26 entries outside the table).

Every column the harness runs is under a node word (`set_flags`); none runs
`Spend` without one. The default mode (the reference's parity mode,
`Transaction::verify`'s) is not judged by this job: a change only it reaches
passes here (the review's witness: the default mode's shift-count bound at
`src/script/spend/splice.rs:265`, `>` to `>=`, GREEN on both parts).

## When it runs: always

The job (`ci.yml`'s `sibling`) runs on every dispatch and a tag's call (a pull request into
beta and a push to beta ran it too while there were two lines; `ci.yml` runs on `main` alone
since #1357), and on every one of them it builds the harness and judges: there
is no reach filter (#853's fold, the captain's ruling of 2026-11-10). A list of paths decided
whether the PR's first head judged anything, and the reads found it missed `src/lib.rs`,
`build.rs` and a file renamed out of a listed path, and that no list can see a dependency's
release (no `Cargo.lock` is tracked, so each run resolves afresh). The measured cost: about
1m7s for the job on GitHub, its step 46 s cold with no cache. `tests/arch_ci_pr_runs_the_required_set.rs`
(`the_sibling_job_judges_on_every_event_it_runs_on_with_no_reach_filter_97`) refuses a
condition on any of the job's steps, a `needs:`, a job condition reading more than the event,
a path filter on ci.yml's triggers and a `sibling` step without `sibling_harness.py run`.
Since #853's third fold it holds the whole job and what the job inherits: the `sibling` job's
text, from its key line to its last line (`ci.yml:874-948` at the fold), equals the test
file's `SIBLING_JOB` byte for byte, and the workflow's `permissions:`, `concurrency:` and
`env:` blocks equal `SIBLING_INHERITS`, ci.yml's workflow-level keys `WORKFLOW_KEYS` alone (a
`defaults:` refused wherever it sits), so a change to the job or to what it inherits is a change
to the test in the same diff; a key after a comment is still read inside its block, and the
context `sibling` is reported by this job alone (a twin job in ci.yml or in another workflow
refused). A failure names ci.yml's line, the pinned line and the line found. The second fold
pinned the judging step alone, which a step inserted before it (one rewriting `column.json`
or the judge script, or writing `BASH_ENV` into `$GITHUB_ENV`), a job or workflow `env:`
key, a `container:`, another checkout action or `ref:` passed; each is refused now, and so are
the second fold's plants (`continue-on-error` on the step or the job, `|| true`, an `exit 0` or
an `echo` before the harness, `exit "$rc"` changed to `exit 0`, `--corpus seed`, `shell: sh`,
a job `defaults:`), the named rules above kept beside the pin to say why a change matters
(`the_sibling_job_and_what_it_inherits_are_pinned_whole_97`,
`the_sibling_step_is_pinned_and_no_failure_of_it_is_absorbed_97`). `shell: bash` is
GitHub's `bash --noprofile --norc -eo pipefail {0}`: the block stops at its first failing
command, and the harness's status is taken from `PIPESTATUS[0]` between `set +e` and `set -e`
and returned by `exit "$rc"`.

The pin lives in `tests/sibling/PIN` since #97's judge lane: one line of 40 lower-case hex
digits and a newline, read by the job's `pin` step (anything else refused) and handed to the
sibling's checkout and the judging step; `tests/arch_ci_sibling_judge_97.rs` holds the file and
its equality with `column.json`'s `sibling`. The pin moves by a pull request of that file and the
re-recorded column alone, never by an edit of `ci.yml`.

What the pin cannot hold, and what holds it now: the arch test, the workflow and the judge all
travel in the pull request's own tree, so a pull request that edits the job edits the pin beside
it. The two stages of the judge below hold that against a pull request by a machine (#97's wiring
lane): stage R (`.github/workflows/sibling-run.yml`, job `raw`) runs on every pull request into
beta or main with no secret and uploads the raw output; stage J (`.github/workflows/sibling-judge.yml`,
the trampoline, on main) judges it with the line's scripts, pin rules and column rules (the line:
beta until the minor's merge, main after it; "The line", below), never the head's, and posts the
App's check `sibling-judge`. A pull request that edits the judging files is class J and judged by
the line's copy of them; one that moves the pin is class P;
neither can change the rules its own verdict is read by. What remains is the manual's stated
limit (below, "What the judge does not hold"): the raw output is written by the head's own code
on the runner. `sibling-judge` is required by no protection until it becomes a required check on
`main` in the sitting of the minor's merge, after that pull request's own check reads GREEN and
only when `RELEASING.md` step 16's precondition holds, and never on `beta` (`RELEASING.md` step
25, by the comment of 2026-12-01 on issue #97), so until then the sentence above stays true of
what a merge needs.

Nor was `sibling`, the `ci.yml` job's own context, ever in beta's protection. Read live on
2026-11-14 (`gh api repos/Calhooon/bsv-rs/branches/beta/protection/required_status_checks --jq
'{strict, checks}'`): `strict: true` and five contexts (`Test Suite (ubuntu-latest, stable)`,
the context of the job that held `beta` to carry `main`, since removed (#1357), `semver`, `lint`,
`checks`), none of them `sibling` or the App's. The job ran and judged on every pull request
into beta while there were two lines, a red one blocking no merge (#97's comment of 2026-11-14,
fact 1); since #1357 no pull request runs it, and no protection names its context.

## column.json

| Key | What |
|---|---|
| `sibling` | the sibling commit the column was read at (`tests/sibling/PIN`, read by `ci.yml`'s `sibling`) |
| `rules_pin` | `harness/rules/bsv-rs.json`'s `pin` at that commit |
| `withheld` | entries the public edition withholds (`"tx": "WITHHELD: ..."`), dropped from the staged copy per corpus: `gen` 150 at `1c051eae` |
| `corpora` | per corpus: the counts above, `unknown_messages`, the explained `rules` rows and the staged corpus file's sha256 |
| `notes` | an entry's ruled change, printed beside it when it differs; kept by `--record` while the entry is held |
| `words` | per corpus, per entry: one `[verdict, reason]` when the three words agree, else `{"rec", "spec", "mempool"}`; one line per entry |

Another `sibling`, `rules_pin`, `withheld` or corpus sha256 is exit 2: the
wrong pin, never a verdict. So is a corpus of the run that the column's
`corpora` or `words` does not carry (nothing would judge it), a corpus the
column carries that the run does not (a run judges the whole column; #853's
second fold, where a run over a subset exited 0), and a corpus of the run's
record (`sibling.json`) its manifest lacks, or the other way (its file and counts
would go unread). An entry the column holds and the run lacks is RED, named.

## Re-recording (one command)

From a GREEN-on-verdicts run of this tree, with the sibling checked out at the pin:

```sh
python3 -B .github/scripts/sibling_harness.py run --tree . --sibling <bsv-script-lean checkout> \
  --rev <pin> --corpus all --scratch <empty dir> --out <empty dir> --column tests/sibling/column.json \
  ; python3 -B .github/scripts/sibling_harness.py compare --manifest <out>/bsv-rs/manifest.json \
  --column tests/sibling/column.json --record
```

`--record` refuses a run with an unexplained divergence, a message outside the
sibling's code table, an explained rules row or an abort witness; and at the
column's own pin (`sibling` and `rules_pin` unchanged) it refuses a run whose
counts, corpus files, corpora or withheld counts differ from the column it
replaces, or any entry whose verdict under any of the three words (`undecided`
included) differs from the column's, entry by entry (#853's second fold: two
offsetting flips, one entry decided to undecided and another the other way, or
two verdicts swapped, kept every total and were written), naming at most 20
entries and then a count; so at a fixed pin it moves an error's words and
nothing else. The agreement class is not held per entry: at the pin the node's
verdicts are the corpus file's, whose sha256 is held, so it moves only with a
verdict. It writes the column's bytes (`column_text`: sorted keys,
one line per entry), never by hand. A ruled reason change adds its `notes` line
(`crypto-00079`: #657). Moving the pin is a commit of its own (Q97.6): `tests/sibling/PIN`
and the re-recorded column together, nothing else (the judge's class P).

## Exit codes

0 both parts GREEN; 1 a verdict divergence, an explained row, a count moved, or a
word that differs from the column (or an entry absent from either side); 2 a
setup stop (the harness did not build or was killed by a signal, another pin, a
corpus the column does not carry or the run does not, a run's record and
manifest naming other corpora, a `--record` at the pin that would move an
entry's verdict, a column carrying an explained row, an empty
or unreadable report, an error of the script itself, which prints a `SETUP STOP`
line the step summary carries). Measured on this host
(`docs/lanes/fix-97-s1.md`): about 18.5 s cold, 11 s with the crate rebuilt over
cached dependencies, 3 s warm, all nine corpora (13,765 entries).

## The line (#97: which branch the judge serves, one rule)

The rule, as a newcomer can state it: **there is one line, `main`, once `main`'s history contains
the commit `ONE_LINE_COMMIT` (`d3aec0f0fbb38d6e56d51453aef24835d555f548`, the commit of the last
prerelease of the 0.9 line, tagged `v0.9.0-beta.13`, a commit of beta); until then the judge's line
is `beta`. A pull request whose base is the line is owed a check, judged by the line's copy of the
judge's files at the line's tip.** The commit is the witness because a pick makes a new commit: no
landing that main's guard admitted while there were two lines could put it in main's history, only the release's one merge
of beta's history can; nothing in a tree can be deleted to take it away; and what becomes of beta
later moves nothing.

Two sites read it, each itself, each carrying the forty digits once under the name
`ONE_LINE_COMMIT` (`tests/arch_ci_sibling_judge_97.rs` holds both; the reader of the line that
held a third copy is removed, #1357):

- Stage R's step `Check out the line` (`sibling-run.yml`) fetches `refs/heads/main` with its history
  and no tree, and the commit by its id, then asks `git merge-base --is-ancestor`: 0 is one line
  (main), 1 is two (beta), and any other exit, a shallow history or a failed fetch ends the job with
  `the judge's line cannot be read: ...` (no artifact, so no verdict). It then checks out the tip of
  the line it named by sha to `judge/`. The history is read in a scratch repository under
  `$RUNNER_TEMP` (the trampoline's stands there too, fetched with git's defaults and never
  removed), fetched here with git's automatic maintenance off
  (`-c gc.auto=0 -c maintenance.auto=false`) and never removed: until 2026-12-05 the scratch
  repository stood in the workspace and the step ended with `rm -rf line`, which by chance met the
  detached `git maintenance run --auto` the fetch had started, still writing the commit-graph
  (`rm: cannot remove 'line/.git': Directory not empty`, the judge then `NOT JUDGED: stage R ended
  failure` on a sound head); the runner discards its temp folder, and nothing after the reads
  uses the repository, so leaving it hides no fault (`tests/arch_ci_sibling_judge_97.rs` refuses a
  removal by `rm`, by `find ... -delete` or by a `mv`, a scratch repository in the workspace, a
  second fetch of the history and a fetch with the maintenance on).
- The script asks GitHub (`line_of`): the comparison `compare/<ONE_LINE_COMMIT>...main` (one commit
  a page, its second page: the `status` alone is read, and that page carries no changed files) answers
  `ahead` or `identical` (main's history holds the commit: main) or `diverged` or `behind` (beta).
  Any other answer, or a failed call (an unknown commit's 404 among them), is `LineUnread`, never a
  line: the judgement is a `NOT JUDGED` failure titled `the judge's line cannot be read`, and
  `report`, reading the line itself, posts that failure on the head of the stage R run it judged,
  whatever the pull request's base (the line decides who is owed, so with no line no head is passed
  over), even over outputs that say GREEN; `owed` answers `yes`; the sweep stops with its words and
  exits 1. A dry run reads the same commit by git on its checkout's `origin/main`, refusing in the
  same words when the commit is not there.

Both read `main`'s branch alone: never `HEAD`, never a pull request's merge ref (a merge whose second
parent is the head, so a pull request from beta's history would read one line on its own run) and
never the base of a pull request into beta (beta's history holds the commit already). The script
takes no word for the line from the workflow that calls it. So the switch needs no file changed on
the day: the merge lands, and the next judgement reads main.

The line's earlier form, `main` once main's tree held `.github/scripts/sibling_judge.py`, is refused
by a built case: while there were two lines main's guard admitted a pick of any beta commit by its patch or its link, so a pick
could bring the script to main's tree before the release, switch the line early (and silence the
judge on pull requests into beta), and a later deletion would switch it back.

The self-check: `judge` refuses to judge from a checkout that is not the line's tip as it reads
it, a `NOT JUDGED` failure titled `the judge's checkout is not the tip of <line>`, posted (never a
success, never silence for a pull request owed a check). A trampoline that still checks out beta
after the switch therefore posts that failure on every pull request into main, never a green. The
same failure meets a judgement whose line moved between the trampoline's checkout and the read; its
re-judge reads the new tip.

**The transition** (one removable block in `sibling_judge.py`, `transition_owes` and
`transition_pulls`, between `# ---- THE TRANSITION` and `# ---- end of THE TRANSITION`, with the
one marked call in `is_owed` and the one in `command_sweep`; its tests are `Transition97` in
`.github/scripts/test_sibling_judge.py`): while the line is beta, a pull request into main is owed
a check if and only if its head holds beta's tip and its tree is the tree of beta's tip (the shape
of the one admitted merge: two parents, the second beta's tip, the tree that tip's), and it is judged by
beta's rules against beta's tip (an empty difference: its class N, and the artifact's verdict still
decides GREEN or RED). Every other pull request into main stays silent, as before. The block goes
after the minor's merge: once the line is main it owes nothing, and a pull request removes it whole
with its two calls and its tests.

After the switch: a pull request into main is judged from main's checkout by main's copy of the
judge's files; a pull request into beta is owed nothing (silent, `owed=no`); the comparison of the
trampoline on two branches ("The two lines", rule 2 below) is no longer asked, so a frozen beta
turns no check red; and nothing of the judgement reads beta (`AfterTheSwitch97`), so beta can be
removed later.

Stage R starts only where the pull request's merge ref holds `sibling-run.yml` (GitHub runs the
workflow file of the event's ref, for `pull_request` the merge ref `refs/pull/<n>/merge`). Main's
tree holds no copy today, so a pull request into main starts stage R only when its head descends
from beta (the merge's own pull request does); which line it serves is still the witness's, read on
main's branch, never the presence of a file.

**A change to the judge's own files once the check is required on main**, step by step:

1. Open the pull request into main from a branch of main (class J: the judge's files and their
   test, words beside them; never with P or C).
2. Stage R runs from the head's own `sibling-run.yml` (the merge ref's), with the line's scripts
   (main's tip) checked out to `judge/`; the trampoline judges it with main's copy.
3. A change that leaves `sibling-run.yml` alone reads `success` titled `JUDGE CHANGE: <paths>`:
   judged by main's copy of the script, not the head's (the residual risk named in
   `docs/lanes/fix-judge-line.md`), so its reads decide it, not the check.
4. A change to `sibling-run.yml` reads a failure titled `JUDGE CHANGE (stage R ran this head's own
   file)`: a repository administrator lifts `sibling-judge` from main's protection for its one
   merge after its reads and restores it, read back (`RELEASING.md` step 25).
5. A change to the trampoline (`sibling-judge.yml`) runs from main's file once it lands; after the
   landing, the sweep (`python3 -I -B .github/scripts/sibling_judge.py sweep --app-id 5700082`) and one
   re-judge for each open pull request it names.

## The judge (#97: built on beta by the judge lane, wired by `sibling-run.yml` and `sibling-judge.yml`)

The two-stage judge (decided 2026-11-10; the three design reads of 2026-11-12; the lane record
`docs/lanes/fix-97a.md`). Stage R, a workflow on the pull request's head with no secret, checks
the head out to `head/` and the line's tip to `judge/` and runs the line's script on the head's tree (the head's
own `.github/scripts/` is never executed, so a J diff of the scripts cannot change the script that
writes its own artifact; the rule read's R2 of lane 1, pinned by `test_sibling_judge.py`'s
`StageRScript`). One J diff is the exception: GitHub runs the workflow file the event names, the
pull request's own `sibling-run.yml` for a `pull_request` run and the branch's for a dispatch, so a
pull request that edits `sibling-run.yml` runs ITS stage R, whatever that file says, and uploads
what that file writes. The judge reads the artifact by the same rules as any other; the head is
class J, and since #97's judge change it is never posted a success: where every entry agrees the
check is a failure titled `JUDGE CHANGE (stage R ran this head's own file): <files>` (a RED or a
REFUSED keeps its own title), and only a repository administrator lifting `sibling-judge` from
the line's protection for that one merge lands it (`RELEASING.md` step 25). Every other J diff's green
is a success titled `JUDGE CHANGE: <files>`:

```sh
python3 -I -B judge/.github/scripts/sibling_harness.py raw --tree head --sibling sibling \
  --corpus all --scratch <empty dir> --out <empty dir> --head-sha <head> [--pull-request <n>]
```

and uploads the files `python3 -I -B judge/.github/scripts/sibling_judge.py members` lists as the
artifact `sibling-raw` (`sibling_judge.py pack --out <out> --zip <file>` zips them as the upload
holds them). `raw` judges nothing and reads no column; it writes `stamp.json` beside the run's
files and exits 0 whenever the harness ran to a verdict. Stage J, on the default branch, checks out
the judge's line (below) and runs `sibling_judge.py judge` there, holding no key, then `sibling_judge.py report`,
the one job holding the App's token (`bsv-rs-sibling-judge`, ID 5700082, from the environment
`sibling-judge`), which creates the check run `sibling-judge` once, already completed. The
script names no App id and no secret: the id is an option, the token the environment's.

The judge's line, in each job of the trampoline (#97): there is one line (`main`) once the
history of refs/heads/main holds the commit `ONE_LINE_COMMIT=d3aec0f0fbb38d6e56d51453aef24835d555f548`
(the commit of `v0.9.0-beta.13`, on `beta`), else two (`beta`). A pick makes a new commit, so no
landing `main`'s guards admit puts that commit in `main`'s history but the release's merge of
`beta`'s history; nothing deleted from a tree takes it out again, and what later becomes of `beta`
does not move it. (An earlier form of this step read whether the tree at `main`'s tip held
`.github/scripts/sibling_judge.py`; it was set aside before landing because main's guard of that time admitted a
pick of any `beta` commit by its patch or its link, so a pick could bring that file to `main`
early, and a later deletion could take it back.) Each job reads it before its checkout, in a step
of its own (`The judge's line`): the history of refs/heads/main and the commit by its id, fetched
from the repository itself with no tree and no credential, never `HEAD` and never a pull
request's ref (GitHub's merge ref is a merge whose second parent is the head, so read there a
pull request from `beta`'s history would read one line on its own run);
`git merge-base --is-ancestor` answers 0 (one line) or 1 (two). Three answers, never two: a
failed fetch, a shallow repository or any other exit ends the job with the reader's words
(`::error::the judge's line cannot be read: ...`; `judge`'s failure is `report`'s `NOT JUDGED`, a
failure in `report` posts nothing), never a fallback to either branch; the job then checks out
`refs/heads/<line>`. The literal stands in each job under the name `ONE_LINE_COMMIT` (the
trampoline runs from `main` before any checkout and sources no script), the name every reader of
the line gives it. `tests/arch_ci_sibling_judge_97.rs` holds the trampoline's half
(`the_trampoline_checks_out_the_judges_line_97`: the step before each checkout is the sentence
alone and the checkout takes its ref, sixteen plants refused, `HEAD`, a pull request's ref, a
refusal that falls back, a second constant and the file-presence sentence among them;
`no_step_of_the_trampoline_names_beta_but_the_lines_fallback_97`: `refs/heads/beta` nowhere in the
file's code, `beta` in the answer for two lines alone;
`every_one_line_commit_under_github_is_the_same_97`: every assignment of `ONE_LINE_COMMIT` under
`.github/` holds the same forty digits, the trampoline once in each job).

`judge`'s rules, in this order (the shape of the change before the state of the run, so a bad
pin reads `REFUSED` and never `NOT JUDGED`):

1. **The run and the pull request.** The head is the run's `head_sha` as GitHub answers
   `actions/runs/<id>`; the run's `path` is `.github/workflows/sibling-run.yml` (never its
   name), its `head_repository.id` this repository's, its event `pull_request` or
   `workflow_dispatch`, and `commits/<head>/pulls`, asked at judge time, holds an open pull
   request with that head, both repositories this one, owed a check ("The line": base the line,
   or the transition's shape). Otherwise no check, a line
   in the log (`post` `no`). One verdict per head (fix-97c): a judgement of a stage R run judges
   the newest stage R run of the same head (`resolve`: by id, among the runs whose path, head
   repository and event are stage R's, at the run's latest attempt), so a run nobody will judge (one
   a `GITHUB_TOKEN` dispatch started, which raises no `workflow_run`) never silences the run that
   would be; and the identity above is read on the run judged, never on the run that called. When
   that newest run or attempt is still running, the judgement waits for it (`--wait`, 300 seconds,
   a read every 15) and judges it once it completes; still running after the wait: no check, a line
   in the log, and the sweep names the head with its re-judge. The wait is bounded twice (#958): by
   its count of reads and by the clock, the reads' own time counted, so it ends within `--wait`
   seconds and one read whatever GitHub's pace. `report` resolves again with no wait
   and posts nothing while the newest run runs; where it owes a check and the judge job wrote
   `post` `no`, it does not trust the `no` and posts `NOT JUDGED` with the re-judge. `judge` writes
   the run and attempt it judged beside its verdict (`run`, `attempt`), and `report`, handed them as
   `JUDGED_RUN` and `JUDGED_ATTEMPT`, posts that verdict only when its own resolution names the
   same run and attempt: a newer run or attempt that completed between the two jobs gets `NOT
   JUDGED` with its re-judge, never the older run's verdict; names that do not read, or a success
   that names no run, the same (#958; the trampoline hands the two names on since
   fix-97-trampoline2's sitting, two `outputs:` of `judge` and two `env:` lines of `Report`; a
   trampoline that hands on neither, main's copy until its pick, is read as before). The table of
   interleavings, with the test of each row, is `docs/lanes/fix-97c.md`, rows 10 to 16 in
   `docs/lanes/fix-958-judge.md`. Until fix-97c a run that
   a newer `sibling-run` run or a newer attempt superseded earned no check, and trusted that run's
   own judge to come, which never came for a run the `GITHUB_TOKEN` started (witness 11, #947). No
   branch name enters a URL.
2. **The two lines.** Every fact of the line is read at one sha, `git rev-parse HEAD` of the
   judge's checkout, which must be the line's tip as the script reads it (the self-check, "The
   line"), else `NOT JUDGED`. While the line is beta, main is `github.workflow_sha` and the file
   the run executes (`<workflow_sha>:.github/workflows/sibling-judge.yml`) must be beta's, else
   `NOT JUDGED` naming the line that is behind; once the line is main this comparison is not asked.
3. **The head.** Never checked out: its `tests/sibling/PIN` and `tests/sibling/column.json`
   are blobs read by `git cat-file` after a fetch by sha, mode 100644 each. The head must hold
   the line's tip (`git merge-base --is-ancestor`), else `REFUSED: behind <line> by N commits`.
4. **The class**, from `git diff --raw -z --no-renames --no-abbrev <beta> <head>` (the names and
   modes, a rename its old name deleted; no API list, whose compare stops at 300 files and whose
   pull request files at 3,000); a mode other than 100644 at a J, P or W path refused. The table,
   the earliest match deciding:

   | Class | Paths |
   |---|---|
   | P | `tests/sibling/PIN` |
   | W | `tests/sibling/column.json` |
   | N | `CHANGELOG.md`, `docs/**`, every `CLAUDE.md`, a Markdown file directly under `changelog.d/` (a changelog entry between releases, `changelog_fragments.py`), a Markdown file directly under `tests/rows/` (a row of the tests' guide, `rows_from_sources.py`); in either folder a file that is not Markdown (the suffix `.md`, read case for case) and a deeper path are C |
   | J | `.github/workflows/sibling-run.yml`, `.github/workflows/sibling-judge.yml`, every path under `.github/scripts/` whose file name or a directory name carries `sibling_`, every other path under `tests/sibling/`, `tests/arch_ci_sibling_judge_97.rs` |
   | C | every other path, `.github/workflows/ci.yml`, `.github/workflows/sync-main-into-beta.yml` and `tests/arch_ci_pr_runs_the_required_set.rs` among them |

   At most one of J, P, C; N rides with any; W rides with C, with P or alone, never beside J (so
   in a J diff the column is beta's). No class makes a check green by itself: every class is
   judged from its artifact. A J diff's title reads `JUDGE CHANGE: <paths>`, in place of `GREEN`
   or after a failure's opening word, save one row:

   | Head | Every entry agrees | A divergence or a refusal |
   |---|---|---|
   | J, `sibling-run.yml` the same blob as beta's | `success`, `JUDGE CHANGE: <paths>` | `failure`, `RED (JUDGE CHANGE: <paths>): ...` or `REFUSED (...)` |
   | J, `sibling-run.yml` a changed path (its blob not beta's; a head that removes it starts no stage R and gets no check) | `failure`, `JUDGE CHANGE (stage R ran this head's own file): <paths>` | as the row above |

   The second row's artifact is what the head's own stage R file wrote, so no agreement in it is the
   judge's (`test_a_head_whose_own_stage_r_file_differs_from_betas_is_a_failure_titled_judge_change_97`). N cannot move a verdict:
   `tests/arch_ci_sibling_judge_97.rs` refuses an `include_str!`, `include_bytes!` or
   `include!` of such a file (`CHANGELOG.md`, a path under `docs/`, `changelog.d/` or
   `tests/rows/`, a `CLAUDE.md`) under `src/` or in `build.rs`. A row file is read by the guide's
   own tools (`rows_from_sources.py`, the nightly's and a pull request's test selection) and by the
   `arch_*` tests that check the guide, as the table of `tests/CLAUDE.md` it was a line of was;
   stage R builds the crate's library alone, so no row reaches an entry the judge compares.
5. **The pin.** The head's PIN blob is `^[0-9a-f]{40}\n$`, the line's unless the class is P, and
   `repos/Calhooon/bsv-script-lean/compare/<pin>...main` answers `behind_by` 0 (a commit only a
   fork of the sibling carries, which GitHub serves by sha through the parent, is refused).
6. **The column's rules** (2026-11-10): no explained row and no abort witness; recorded at the
   head's pin (its `sibling`, `rules_pin`, `withheld` and every corpus sha256 the judge's own
   staging of the sibling at the pin, fetched by sha, nothing of it executed); outside P it moves
   words alone against the line's (`held_at_the_pin`, `verdicts_moved`); in P no corpus and no judged
   entry is dropped, `withheld` does not grow, and an entry whose corpus line the pin move left
   unchanged keeps the line's words.
7. **The run's state.** The artifact is read only from a run whose attempt ended `success`;
   any other conclusion is `NOT JUDGED` naming it and the failed step. Exactly one unexpired
   `sibling-raw` of the run, its head and this repository, created at or after the judged
   attempt's `run_started_at`, the two parsed and compared as times (`instant`: a creation time or
   a start that does not read as a UTC time is `NOT JUDGED` naming it; stage R uploads with `overwrite: true`, so a re-run replaces the
   earlier attempt's artifact, and one GitHub still lists from before the attempt is not counted:
   a re-run is judged, never `NOT JUDGED`, `test_sibling_judge.py`'s `Rerun`); none or two is
   `NOT JUDGED`, and a
   dispatch whose artifact is gone posts `unless-standing`: nothing over a standing verdict, and
   never a success. A verdict stands when the newest completed check of the App on the head (by
   id) is not a `NOT JUDGED` failure: `NOT JUDGED` is no verdict, and `unless-standing` posts over
   it (#958; until then any completed check of the App stood, a `NOT JUDGED` one included). The
   zip is taken by `gh api .../artifacts/<id>/zip` (it follows the 302 to storage) and read in
   memory by the allowlist: no extraction, no `download-artifact`, nothing written under the
   workspace; an unlisted, repeated or oversized member (64 MiB the artifact, 16 MiB a member,
   on the declared sizes), a `..` or a leading `/`, a symlink entry or an unknown `schema` is
   refused. The stamp and the run's record are compared with what the judge read and never used.
8. **The verdict**, `judge_run` over the artifact's files, the head's column and the judge's own
   corpus facts. Then `post`, `conclusion` (`success` or `failure` alone: `neutral` and
   `skipped` would satisfy a required check), `title` and `text` (base64) go to the outputs, and
   beside them `run` and `attempt`, the stage R run and attempt judged (empty when the judgement
   named none).

Every `gh api` call and every git command the script runs through its `Git` class is bounded
(#958): 30 seconds a read, 120 the artifact's download and a git command (the harness's own `git`,
`sibling_harness.py`'s `rev-parse` and `archive` of the fetched sibling when `Facts` stages it, is
not: two local reads, whose hang ends with the job's ten minutes as before). A call that passes its figure is the named error of
its class, a `GitHubError` naming the path or a stop naming the git command, so a hung call ends
the judgement as a failed read does (`NOT JUDGED` with the re-judge; `report` exits 1 naming the
read) where it once spent the job's ten minutes and left no line. The longest wait and the two
reads around it stay within 360 of the judge job's 600 seconds.

A failed check's title opens with one of three words: `RED` (a divergence: the change's),
`REFUSED` (its shape: the classes, the pin, the column's rules, a head behind beta) or
`NOT JUDGED` (stage R, the artifact, the trampoline, GitHub: re-drive). Every string from the
artifact or the head goes into the text inside one fenced block (backticks and control bytes
replaced, 500 bytes a line, 60,000 characters in all, the lines cut counted), save a J diff's
path names, which the title carries after `JUDGE CHANGE: ` (the same bytes replaced, the title
cut at 240 bytes); the script prints
none of it to its log. Every failed check ends with the command that re-judges it (the App has
no webhook: its check's Re-run button does nothing). `judge` and `report` exit 0 whenever a
verdict was reached and posted or nothing was posted on purpose, non-zero only when `report`
could not report: a `workflow_run`'s own jobs sit on main's tip, and a RED in a pull request must
never paint the stable line red.

**A change that needs both sides at once.** A J diff is judged like any other, from its
artifact, with beta's script in stage R (run on the head's tree) and beta's judge in stage J. So a change of an interface the two stages share lands in two pull
requests, the reader made tolerant and then the writer: the `raw` command's options with the
workflow that calls it; `stamp.json`'s fields with the judge's stamp check; the artifact's
members with `members`; `sibling_words.rs` with a public item the harness's adapter builds
against. One that cannot be split is the lift RELEASING describes (the owner's alone).

**The dry run and the sweep.**

```sh
python3 -I -B .github/scripts/sibling_judge.py judge --dry-run --artifact <zip or raw tree> \
  --head <sha> [--beta <sha>] --judge <checkout holding both> --sibling <bsv-script-lean repo> \
  [--pull-request <n>] [--offline]
python3 -I -B .github/scripts/sibling_judge.py sweep --app-id 5700082
```

The dry run calls no GitHub write (and with `--offline` no read: the pin's place on the
sibling's `main` is then unmade) and prints the check it would post; it says which rules it could
not make (the run's identity, the superseded test, the artifact's record, the trampoline's
comparison). The sweep reads and never writes: for every open pull request owed a check (into the line, and the transition's shape) its head,
its newest stage R run (a run whose path, event and head repository are stage R's: GitHub's failed
`push` run of a `sibling-run.yml` it could not parse is none) and whether a verdict of the App
stands (`check stands`: its newest completed check, one whose app id is the configured one, a check
with no app id never standing, the rule read's R3; a `NOT JUDGED` failure is no verdict and reads
`check NOT JUDGED (<its title>)` with the act of a head with no check, #958) or a judgement of the
head is queued or running (`check judge in progress`, read
from the trampoline's runs by their `run-name:`), and the act for each gap as a command, the branch
name quoted by `shlex.quote` there and in every re-push act a check carries (no stage R run: a
dispatch of stage R; only GitHub's failed run of an unparsed file: a push of a `sibling-run.yml`
that parses, since a re-judge of that run is silent (its event) and a dispatch of a file that does
not parse is refused; a run still running: its re-judge once it completes; a run and no check: its
re-judge; a conflict with beta; a fork's head). Its last line reads back the key's environment
(#958): `environment sibling-judge: can_admins_bypass <true|false>; deployment branches: <names>
(main alone)`, or `(NOT main alone: ...)`, or `not read (...)` for a setting GitHub did not
answer; the line is a read-back for whoever runs the sweep and moves no exit status.

`sibling_judge.py owed --run-id <run> --repository <owner/name> --repository-id <id>` answers, with
no key, whether a check is owed for a run: one line, `owed=yes` or `owed=no`, to the output file.
It makes `report`'s own two reads (`resolve` with no wait, `identity`): `no` exactly where `report`
would post nothing, `yes` otherwise and whenever a read fails, so no failure of it can silence a
check. The trampoline calls it since fix-97-trampoline2's sitting (#958's line on the mint's
order): `report`'s step `Is a check owed` (id `owed`) runs it under the job's own token, before
the step that mints, and the mint and the post carry one condition,
`steps.owed.outcome != 'success' || steps.owed.outputs.owed != 'no'`: both are skipped only when
the asking succeeded and answered a plain `no`, so a fork's stage R run mints no token. The step
is `continue-on-error: true` with `timeout-minutes: 3`: an asking that fails, hangs or writes no
answer is read as owed, and `report` decides as it did. One window is new and fails closed: a
newest run still running when `owed` reads and completed when `report` would have read is now
silence where `report` posted `NOT JUDGED: the judge posted nothing where a check is owed`; that
run's own judgement posts, and the sweep names the head (`check absent`, with its re-judge) where
a token started the run. The mint names the App by its client id, the input `client-id` from the
environment's variable `SIBLING_JUDGE_CLIENT_ID`, and no `app-id` (#1358): the pinned action marks
`app-id` deprecated (`Use 'client-id' instead.`) and reads it only where `client-id` is empty.
`SIBLING_JUDGE_APP_ID` stays for `report --app-id` and the sweep, which name the App's checks by
its numeric id.

## A group of main's merge queue

`sibling-judge` is a required check of `main`, and a required check no run reports on a group's
head holds the queue until its timeout. So stage R takes `merge_group` on `main` (`branches:
[main]`) and runs the same job on the group's head, the commit the queue merges; the stamp carries
the pull request the group's branch names (`gh-readonly-queue/main/pr-<n>-<sha>`, read from
`GITHUB_REF`, the step failing on any other). The trampoline needs no trigger of its own: it runs on
the `workflow_run` of every completed stage R run, whatever started it, and posts on the run's head.

The judge reads a group's run as a pull request's, rule for rule: the run is stage R of this
repository (its path, its head's repository, the event `merge_group` beside `pull_request` and
`workflow_dispatch`); the pull request is the one the run's branch names, read by its number,
open, into the line and from this repository, the branch's queue the line's (`QUEUE_BRANCH`,
`group_pull_request`), and silence otherwise (a group's head is never asked for the pull requests
that carry it, since none does). What differs is the commit each comparison is made against. A
pull request's head is compared with the line's tip; a group's head holds, under the pull request's
own commits, the line's tip and, when a group is queued ahead of it, that group's commits. So the
judge walks the pull request's commits down from the group's head, their count GitHub's (each one
commit on one parent, the queue's method being rebase; anything else `REFUSED`, a count that does
not read `NOT JUDGED`), and the commit under them is the group's base for that pull request:

- **behind the line**: the group's base must hold the line's tip (`git merge-base
  --is-ancestor <tip> <group base>`), else `REFUSED: behind main by N commits`, N counted from
  the group's base; a group the queue built on the line's tip, or on a group ahead that holds it,
  passes;
- **the class**, **the pin** and **the column**: the diff, the pin and the column the rules compare
  with are the group's base's, so a pull request queued behind another is judged by its own
  commits (a judge change behind a crate change is a judge change, a crate change behind a pin
  change is judged at the pin it holds), and named `the group's base` in the check;
- **the stamp, the oracle's run, the stage R file's own change**: as for a pull request, the
  stamp's pull request the group's.

The check's header names the group's pull request and its base. A group is not swept (`sweep`
lists open pull requests); a group that gets no check holds the queue until the queue's timeout
and leaves it, and a re-judge (`gh workflow run sibling-judge.yml ... -f run_id=<run>`) or a
re-run of its stage R posts one while the group stands.

## Where no check is posted, and the re-drives

Silence is named, not excluded (`RELEASING.md` step 25 carries the same list). No `sibling-judge`
check is ever posted for: a pull request in conflict with beta (GitHub starts no `pull_request`
run); a skip instruction in the head's commit message; a head pushed with the `GITHUB_TOKEN`; a stage R run the `GITHUB_TOKEN`
dispatched, by itself (GitHub: "events triggered by the `GITHUB_TOKEN` will not create a new
workflow run", `workflow_dispatch` and `repository_dispatch` excepted, so its end starts no
`workflow_run`; witness 11's run 43476255821), which is judged only when a judgement of another
stage R run of its head resolves to it, or when its dispatcher dispatches the judge itself (it
takes the run's id from the dispatch's answer, waits for the run and dispatches
`sibling-judge.yml` on main with the id); a `sibling-run.yml` that does
not parse or changes its `name:` (the trampoline's `workflow_run` names `sibling-run`); a base
changed to beta after the pull request opened; a token step that fails; an environment that
refuses the `report` job; an event GitHub drops. The two re-drives:

```sh
gh workflow run sibling-run.yml --repo Calhooon/bsv-rs --ref <branch>        # a new stage R on the head
gh workflow run sibling-judge.yml --repo Calhooon/bsv-rs --ref main -f run_id=<run>   # the run judged again
```

and the sweep (`sibling_judge.py sweep --app-id 5700082`) names every open pull request's gap
with its act. Both workflows carry the head's sha in their `run-name:`, a re-judge dispatch of `sibling-judge.yml` the stage R run's id. A re-run of stage R is
judged from its own attempt's artifact (`overwrite: true` on the upload, the judge's attempt
filter), never `NOT JUDGED`.

## What the judge does not hold

The judge holds the judging files, the pin and the column against a pull request; it does not
hold the raw output against the head's own code, since stage R runs the head's `build.rs`, its
dependencies and the crate itself on the runner that writes that output. A head that lies in its
raw output (a `build.rs` that rewrites the words, a crate that prints the column's answers) is
held by the reads of the change, no machine: review's to catch. The same holds of a pull request
that edits `sibling-run.yml` (class J): GitHub runs that pull request's own stage R, so its
artifact is whatever its file writes, and so the judge posts it no success: its best check is the
failure `JUDGE CHANGE (stage R ran this head's own file)`, and a repository administrator's lift of
the context for its one merge is what lands it, after its reads.

The `report` job's reads (the run, `commits/<sha>/pulls`, the trampoline's runs, the check runs)
go through the App's token, which holds `checks: write` alone: they work only while the
repository is public, whose resources those endpoints serve without a permission. A private
repository makes `report` exit 1 and post nothing.

Two settings outside every file hold the key: the environment `sibling-judge`'s deployment branch
policy (`main` alone) and its `can_admins_bypass` (true when read on 2026-11-13 and 2026-11-14,
false when read on 2026-11-29, by `gh api repos/Calhooon/bsv-rs/environments/sibling-judge` and by
the sweep's last line, which reads both back on every run; `RELEASING.md` step 25 reads both back
beside the protection in every sitting that touches the judge), each an admin's to change; and
the trampoline's concurrency group keeps one pending judgement per head, a newer pending one
replacing the older (GitHub's documented rule), recovered by every judgement judging the newest
stage R run of its head and by the sweep. The group is the head's for an event's
judgement and the run id's for a dispatch, so a dispatch may run beside an event's judgement of
the same head: both judge the head's newest stage R run, and beta's strict protection bounds a
slower one posting last (the file's comment says so since fix-97-trampoline2).

A RED on beta's own push run of `sibling` (a dependency's release: no `Cargo.lock` is tracked, so
each run resolves afresh) turns every pull request RED with no change of its own at fault, and
holds them all until the repairing pull request lands.

The tests: `.github/scripts/test_sibling_judge.py` (hermetic: a fake of the one GitHub class
counting every write, a sibling, an upstream and beta's clone built under a temporary directory;
`fixtures/sibling_judge/` holds the two run records of 2026-11-12 as GitHub answered them, less the
fields the judge never reads, the `path` alone replaced; no real fork is used, the identity
table's foreign `head_repository.id` is that witness), run by `checks`' `judge-tests` with
`test_sibling_harness.py`; and `tests/arch_ci_sibling_judge_97.rs`, which also pins both workflows
whole, byte for byte, beside the named rules of each (`stage_r_holds_its_named_rules_97`,
`stage_j_holds_its_named_rules_97`, `the_key_the_environment_and_workflow_run_belong_to_the_trampoline_alone_97`,
and since #958's sitting `the_trampoline_asks_before_it_mints_and_hands_report_the_run_judged_958`:
the asking before the mint with no key, the one condition on the mint and the post, the six
outputs and the two names handed on, `owed_and_bound_refusals`).

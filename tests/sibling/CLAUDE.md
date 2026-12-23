# Rules

Reference: the sibling `bsv-script-lean` at the commit `tests/sibling/PIN` names.

## When it runs: always

1. The `sibling` job of `ci.yml` judges on every event it runs on, with no reach filter, no
   step condition and no failure absorbed; its text and what it inherits are pinned byte for
   byte, so a change to either changes `tests/arch_ci_pr_runs_the_required_set.rs` in the same
   diff.

## The column and the pin

2. Zero divergences from the node: an explained rules row, an abort witness or a message
   outside the sibling's code table is refused, never recorded and never waived
   (`.github/scripts/test_sibling_harness.py`).
3. A change of a reason on purpose re-records `tests/sibling/column.json` in the same commit,
   never by hand, by the one command with `--record`, from a run green on verdicts:
   `python3 -B .github/scripts/sibling_harness.py compare --manifest <out>/bsv-rs/manifest.json --column tests/sibling/column.json --record`
   after `sibling_harness.py run --tree . --sibling <checkout> --rev <pin> --corpus all
   --scratch <empty dir> --out <out>`; at the column's own pin it
   moves words and no verdict (`.github/scripts/test_sibling_harness.py`).
4. The pin moves by a commit of `tests/sibling/PIN` and the re-recorded column together and
   nothing else, never by an edit of `ci.yml` (`tests/arch_ci_sibling_judge_97.rs`).
5. A new reason no prefix of the sibling's code table matches, or a change to a public item the
   harness's adapter builds against (`SpendParams`), cannot land here alone: it waits on the
   sibling's change and a pin move; no test: the remedy is in the sibling.

## The line

6. The judge's line is `main`: a pull request into `main`, or a group of its merge queue, is
   owed a check judged by `main`'s copy of the judge's files at its tip, and nothing of the
   judgement reads `beta` (`tests/arch_ci_sibling_judge_97.rs`,
   `.github/scripts/test_sibling_judge.py`). A pull request's head behind `main`'s tip is
   judged on its own change over its one merge base with the tip (the class, the pin and the
   column read against that base), its copy of `sibling-run.yml` must be the tip's, and its
   title says what was judged (`GREEN on its own change over <merge base>, <n> commits behind
   main`); it is judged so only when one GET of the rules active on `main`, made with the
   judge's own token, finds the merge queue rule (rebase or squash, all-green) beside its ruleset's rule
   requiring `sibling-judge`, and is refused as behind `main` otherwise, with no single merge
   base, or when that read fails. Such a green is no verdict on `main`'s tip: the queue judges
   the group built on the tip before anything lands (`.github/scripts/test_sibling_judge.py`).

## The judge

7. Stage R runs the line's script on the head's tree, never the head's own scripts:
   `python3 -I -B judge/.github/scripts/sibling_harness.py raw --tree head`
   (`.github/scripts/test_sibling_judge.py`).
8. A change to the judge's own files (class J) goes alone, never with a pin move (P) or a crate
   change (C), and is judged by the line's copy; one that edits
   `.github/workflows/sibling-run.yml` is never posted a success and lands only by the lift
   `RELEASING.md` step 25 describes (`.github/scripts/test_sibling_judge.py`).
9. A change of an interface the two stages share (the `raw` options and the workflow that calls
   them, the stamp's fields and the judge's stamp check, the artifact's members,
   `.github/scripts/sibling_words.rs` and an item the adapter builds against) lands in two pull
   requests, the reader made tolerant and then the writer; no test: the order of two pull
   requests is no property of one tree.
10. A guide and a changelog fragment are class N and reach no verdict: none is read
    by an `include_str!`, `include_bytes!` or `include!` under `src/` or in `build.rs`
    (`tests/arch_ci_sibling_judge_97.rs`).

## A group of main's merge queue

11. Stage R takes `merge_group` on `main`, since a required check no run reports holds the
    queue, and a group is judged by every rule a pull request's head is, each comparison made
    against the group's base. The base of a pull request of several commits is read by the
    queue's method, one GET of the rules active on `main`: squash lands one commit, rebase each;
    a method the judge does not take, or a read that fails, judges nothing
    (`.github/scripts/test_sibling_judge.py`).

## What the judge does not hold

12. The raw output is written by the head's own code on the runner (its `build.rs`, its
    dependencies, the crate), so a head that lies in it is held by the reads of the change;
    no test: no machine sees past what the head's code wrote.
13. Two settings outside every file hold the key, the environment `sibling-judge`'s deployment
    branches (`main` alone) and its `can_admins_bypass`, each read back by the sweep's last line
    and by `RELEASING.md` step 25; no test: they are settings of the repository, not the tree.
14. The `report` job's reads work only while the repository is public; no test: a setting of
    the repository.
15. While main's merge queue ruleset is switched off for the lift of rule 8, a head behind
    `main` is refused (rule 6's read finds no active queue), and nothing asks that a head judged
    on the tip still hold it when it merges: the one pull request merged in that window holds it
    itself, and the sweep is run right after the ruleset is back; no test: a setting of the
    repository.

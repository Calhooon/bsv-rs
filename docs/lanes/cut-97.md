# Lane cut-97: the judge posts no success on a head that changes stage R's own file (#97)

Started from `origin/beta` at `3e403652e89a320efbe7f12c6f322981d21ca450`. Opened as #1160.

## What the issue asked

The comment of 2026-11-14 on #97 (a finding of the reads of 2026-11-13): a pull request that edits `.github/workflows/sibling-run.yml`
runs its own stage R, so the judge's `success` on it (titled `JUDGE CHANGE: <paths>`) was
written from an artifact the head's own file chose. The option recommended there is built: such a
head is posted `failure`, titled `JUDGE CHANGE (stage R ran this head's own file): <paths>`, and
lands only through a repository administrator's lift of the context for its one merge
(`RELEASING.md` step 25). Every other judge-only diff keeps its success.

The issue's decision of 2026-11-12 on when `sibling-judge` becomes required (after the
witnesses and the soak) is not acted on here: no protection is read or changed.

## The change

- `.github/scripts/sibling_judge.py`: the title constant `OWN_STAGE_R`; in `_judge`, after every
  rule has passed, a head whose changed paths include `sibling-run.yml` keeps the conclusion
  `failure` under that title, with a text naming why and the lift.
- `.github/scripts/test_sibling_judge.py`: three new tests and two widened (the rows in
  `tests/CLAUDE.md` and the CHANGELOG entry).
- `tests/sibling/CLAUDE.md`: a table of the two J rows in the classes section; the paragraph on
  stage R's exception and "What the judge does not hold" re-worded. `RELEASING.md` step 25: the
  sequencer's line and the lift re-worded.

## RED

On the base script, with the new tests: 3 failures (`success` where `failure` was asked, at
`judge` for both diffs and through `report`). With the change: 145 tests pass (the third new test, the title cut at 240 bytes, passes on the changed script alone: on the base script its title is `JUDGE CHANGE: ...` and its conclusion `success`).

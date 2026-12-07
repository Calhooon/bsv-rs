# The changelog between releases

Between releases an entry of the changelog is a file of its own in this folder,
`changelog.d/<YYYYMMDDTHHMMSSZ>-<slug>.md`: the stamp the UTC time it is written and the slug
lower-case words joined by `-`. `python3 -B .github/scripts/changelog_fragments.py name <slug>`
prints the path. The file holds the entry as it reads in a section: its `### ` heading on line 1,
its text, its `Migration:` paragraph and its own `### Notes` heading, if any. A change adds that
one file and never edits `CHANGELOG.md`.

`--check` in the Test Suite's plan step holds the form, `assemble` prints the section as it would
stand, and the release pull request's `fold <version> <date>` writes the fragments under the
release's heading and deletes them (`RELEASING.md` step 3). This file is no fragment: every
reader of the folder skips it by its name, and the fold leaves it.

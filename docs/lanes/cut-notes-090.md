# cut-notes-090: the 0.9.0 release's notes carry every break and advisory of the 0.9 line

Base: `origin/beta` at `c548f09e`. Documents, one generator script and its tests; no line under `src/`, no file of the release pages' class (`front-pages.yml`, `front_pages.py`, its tests and fixtures, `release.yml`'s `page` and `front-pages` jobs) changed.

## What was wrong

The Release page's notes are built by `notes()` of `.github/scripts/front_pages.py` from the tag's changelog section alone (`section(changelog, version)`): each `### ` heading a bullet, each `Migration:` paragraph under a heading that is not a `### Notes` heading a migration line. The release commit may change nothing but the manifest's version and the changelog's headings, so it turns `## [Unreleased]` into `## [0.9.0] - <date>`. The 0.9 line's entries stand under its thirteen prerelease headings (`[0.9.0-beta.1]` to `[0.9.0-beta.13]`), so the release's section held none of them.

## Measurements (2026-12-02, at `c548f09e`, with the reader itself)

(a) The notes of a copy whose `[Unreleased]` is renamed `[0.9.0] - 2026-12-05`, read by `front_pages.notes` with no advisory source: 927 characters, two bullets (a CI entry and a test entry), two migration lines, no breaking change and no advisory.

(b) The line's sections, entries by kind (the reader's bullets) and breaking entries (a heading saying `(breaking)`, `test_changelog_breaks.py`'s `breaking_entries`):

| Section | Entries | Breaking | Migration paragraphs |
|---|---:|---:|---:|
| `0.9.0-beta.13` | 109 | 35 | 72 |
| `0.9.0-beta.12` | 1 | 0 | 0 |
| `0.9.0-beta.11` | 9 | 0 | 0 |
| `0.9.0-beta.10` | 1 | 0 | 1 |
| `0.9.0-beta.9` | 5 | 0 | 2 |
| `0.9.0-beta.8` | 124 | 7 | 69 |
| `0.9.0-beta.7` | 85 | 0 | 18 |
| `0.9.0-beta.6` | 16 | 0 | 2 |
| `0.9.0-beta.5` | 24 | 0 | 3 |
| `0.9.0-beta.4` | 36 | 0 | 19 |
| `0.9.0-beta.3` | 28 | 0 | 6 |
| `0.9.0-beta.2` | 62 | 0 | 25 |
| `0.9.0-beta.1` | 47 | 0 | 18 |
| total | 547 | 42 | 235 |

By kind over the line: 219 Fixed, 119 Changed, 72 Added, 43 Tests, 37 CI, 25 Docs, 18 Security, 4 Performance, 3 Removed, 3 Verified, and one each of Benchmarks, Deprecated, Documented, Migration. The prerelease sections up to `0.9.0-beta.7` mark no break with `(breaking)`: their breaks (the optional originator of #329, the memory budget of #331, the privileged fields of #193, the writers' `Result` of #817, among others) stand under `Changed:` and `Fixed:` headings with `Migration:` lines, and `docs/MIGRATION-0.9.md` gathers them (its "How this page was made").

(c) Every entry of the thirteen sections folded under the one heading (a scratch copy): the notes are 111,373 characters, 549 bullets, and of the section's 226 migration lines the reader keeps 65 and cuts 161 (`- 161 more Migration line(s): the changelog at the tag has them.`): `notes()` cuts migration lines from the end while the body is above its own `BODY_LIMIT` of 120,000, the figure it keeps below a GitHub limit of 125,000 that its comment names (`front_pages.py:94`). That figure is not verified here: GitHub's REST documentation for creating and updating a release (https://docs.github.com/en/rest/releases/releases, read 2026-12-02) describes `body` as "Text describing the contents of the tag." and states no maximum. The `page:` job writes the body with `gh release create`/`edit --notes-file`; it neither truncates nor checks the length itself, so a body GitHub refuses would fail that step. The whole fold therefore loses most of the line's migrations from the page.

(d) No earlier release of this crate followed prereleases: the changelog's only prerelease sections are the 0.9 line's thirteen (`## [0.8.0] - 2026-10-21` has none before it).

Published advisories: 39 published on the repository (`gh api` filtered to `state == "published"`, ids alone); the line's prerelease sections name 26 distinct ids, all of them published.

## Design

Two shapes were weighed. The whole fold says each thing once, but its notes lose 161 of 226 migrations to the reader's cut, and the break a caller meets most is not on the first screen. A summary block says a break twice (its prerelease entry and the block), but generated and held by a test it is one place: the block is a function of the prerelease sections and the migration page, and a test regenerates it. No guard of the tree refuses a heading written twice in the changelog (`git grep` for doubled, twice, once over `tests/arch_*.rs` and `.github/scripts`: none reads the changelog's headings). Chosen: the summary block.

The block (`.github/scripts/line_summary.py`) stands at the top of `[Unreleased]` between two marker comments naming the line, in the forms the reader reads:

1. a `### Summary:` heading: the count of breaking changes, a link to the migration page;
2. every breaking entry of the prerelease sections, its own heading's text, with a `Migration:` paragraph: the entry's own migration as the reader reads it, the section it stands in and the rows of `docs/MIGRATION-0.9.md` that name its items (a number it names other than #843, the programme number, or a backticked name of its heading the row's item names), ordered by those rows, so the page's table 1 (ordered by how many dependents meet each break) orders the first screen;
3. every row of the page's tables 1, 2 and 4 that no entry points at (40: the unmarked breaks of the early prereleases among them), as `### Changed (breaking):` with the row's fix as its migration (table 4's "to keep the old answer");
4. one `### Security:` heading per advisory id the sections name, with the entry that names it (its heading when the heading names it, else a `Security` entry, else the section's opening paragraph);
5. a `### Summary:` heading counting the line's other entries by kind and saying that each stands in full in its prerelease section.

The block names only ids the changelog already names; an advisory id reaches the changelog only once published (root rule 12), and the 26 were checked against the published list on 2026-12-02.

Result: 82 breaking changes (42 entries and 40 page rows), 26 advisory ids; the notes of the renamed copy are 76,656 characters with 84 migration lines and none cut, about 43,000 characters under the reader's bound for the entries that land at the release itself.

## Held

`.github/scripts/test_line_summary.py` (ten tests at the base above, fourteen since the section below; run in the Test Suite's plan step on every pull request, before the docs-only exit, since a changelog-only pull request is docs only): the block regenerated equals the tree's; the notes of the renamed copy carry every breaking entry of the prerelease sections with a migration that is not empty, every row of the page's tables 1, 2 and 4, and every advisory id, within the body bound with no line cut; planted, a breaking entry missing from the block (and one added to a dated section after it was written), an advisory id missing and a migration missing are each refused by name, and an entry added under `[Unreleased]` above or below the block leaves it held. `tests/arch_ci_runs_every_test.rs` requires the step's command. RED: on a scratch copy of the tree without the block 2 of 10 (no block; the 42 breaking entries and 26 ids not in the notes); `arch_ci_runs_every_test` on `beta`'s `ci.yml` 1 of 12.

## What it does not hold

The row pointers are a reading by name and number, not a proof that a row is the entry's; an entry with no row names the page as a whole. The block restates what the sections and the page say; a break neither records is not in it. The release's own entries (the fixes that land at the release) are the section's, not the block's: `test_changelog_breaks.py` holds that each of them carries its migration.

## After the release commit (2026-12-03, on `origin/beta` at `3a4f8b73`)

The held test read its line from the manifest and renamed `[Unreleased]` itself, so the release commit (which renames `[Unreleased]` to `## [0.9.0] - <date>`) would have left it no `[Unreleased]` to rename (a `ValueError`), a new `[Unreleased]` above the release's heading would have been renamed into a second, empty `[0.9.0]` section (157 refusals on the tree), and the manifest moved on past the release (`0.9.1`, `0.10.0-beta.1`) would have refused every row of the migration page (83 refusals each). Now the line is the block's (`located(changelog)[2]`), the release's section is read as it stands once its heading is written, and the manifest is asked only that it has reached the block's line. Four planted states on the planted changelog ((a) the release's heading, (b) a new `[Unreleased]` above it, (c) the manifest at the next patch, (d) at the next minor's prerelease) and three on the tree (the manifest at `0.9.0`, `0.9.1`, `0.10.0-beta.1`) are each held; each was RED on a scratch copy with the old reading (one error and six failures). The summary's heading names the minor line before (`line_before`), the `--check` path is run by a test, the prerelease filter and the `Security` entry's precedence are each pinned (each kills its hand-made mutant), and this change carries its own `### CI:` entry under `[Unreleased]` beside the block.

Measured on the new head: the block is 75,500 characters; the notes of the release's section are 77,147 characters, 201 bullets, 84 migration lines, none cut; 82 breaking changes (42 entries, 40 page rows of 83), 26 advisory ids (all 26 among the repository's 39 published), 505 other entries counted by kind. The block's counts do not move with this change's own entry (the block counts the prerelease sections alone); the notes carry it as one more bullet. Without the block the notes of the renamed section are 1,332 characters, and 5 of the 14 tests are RED.

# fix-line-words: the front pages name the lines by version, never by a branch

Base: `beta` at `4b23fe1c`. The README a release ships is its page on the registry for good, and `SECURITY.md` is what a reporter reads; neither may describe where a branch stands as a standing fact. Every sentence below is read against three moments: before a release's line becomes the only one, at the tag, and a month after.

## The census

Read with `git grep -n -i -P '\bbeta\b|\bmain\b|stable line|next minor|prerelease' -- README.md SECURITY.md CONTRIBUTING.md docs ':!docs/lanes' ':!docs/design'` (237 lines; the extended form with `\b` reads fewer on this host's `git grep`, so the Perl form is the census) and the README's marked sentences one by one. Classes: **both** (true on both sides of the merge), **rewrite** (false after it, rewritten), **both-as-written** (false before it if written for after: written so both hold), **other** (another pull request's), **record** (a dated record or data, true as dated), **workflow** (describes a workflow of the same tree, so it is true while that file says so and moves with the file's own change).

### README.md

| Where | Sentence | Class |
|---|---|---|
| F1 | what the crate is | both |
| F2 | the corpus counted | both |
| F3 | differences stated | both |
| F4 (`:13`) | "On `beta` and before every tag cut from it, CI compares ..." | rewrite: "Before every tag is published, CI compares ... and a divergence fails the release" |
| F5, F6 | fuzzing; the wasm32 slice | both |
| F7 (`:16`) | the semver check "on both lines" | other (its sentence and producer) |
| F8 (`:20`) | "the next minor is developed on `beta` and published only as prereleases" | rewrite: "a next minor, while one is in development, is published as prereleases (`-beta.N`) before its stable release" |
| F9 | the post-Genesis rules | both |
| F10 (`:22`) | advisories "published prereleases included" | both |
| F11 to F13 | no performance claim; releases; architecture | both |
| `:3` | the CI badge reads `branch=main` | both (the default branch on both sides) |
| `:237` | "The CI badge reads `ci.yml` on `main`" | both |
| `fn main` in the examples | code | not a line |

### SECURITY.md

| Where | Sentence | Class |
|---|---|---|
| `:31` | "The stable line: the latest patch of the minor on `main`" | rewrite: "the latest patch of the latest minor" |
| `:32` | "The current beta prerelease on `beta`" | rewrite: "A prerelease of the next minor (`-beta.N`), while one is published" |
| new row | the minor before the latest | both-as-written: "as each advisory states: its patched versions name a patch of that minor, or name none" (decides nothing not yet decided) |
| `:33` | older minors and older prereleases: no | both; its upgrade target reworded to "the latest patch of the latest minor" |
| `:35` | "`Cargo.toml` on each line names its version" | rewrite: the version of the tree it is in; and each advisory names the versions it affects and those that carry its fix |
| `:40` | the fix "for `beta` and for the stable line ... under `RELEASING.md`'s direction rule", "their two public CI runs (on `beta` and on the stable line)" | rewrite: "for every line that will carry the fix (on the stable line, as a patch release ...)", "the public CI run of each of them" |
| `:42` | GHSA-82g9-h6jw-r99f "named none on either line on 2026-11-16" | record (pinned by #849's test) |
| `:76` | the six advisories and the prereleases 0.9.0-beta.1 to 0.9.0-beta.7 | record |

`.github/scripts/front_pages.py` reads `SECURITY.md`'s presence on two branches, no sentence of it: nothing it reads moved.

### CONTRIBUTING.md

Absent from the tree.

### docs/

| File | Lines | Class |
|---|---|---|
| `ARCHITECTURE.md` | `:133-145` "The lines" (`main` the stable line, `beta` the programme's line, the merges, tags by branch, "A beta tag", "push of both lines") | rewrite |
| `ARCHITECTURE.md` | `:148-152` the judge | other |
| `ARCHITECTURE.md` | `:124` dependents' triggers, `:169` advisories for `main` and `beta`, `:204-211` the semver step | workflow |
| `ARCHITECTURE.md` | `:186`, `:249` | record |
| `ARCH-RULES.md` | `:143`, `:275-276`, `:312`, `:382-391` | workflow |
| `ARCH-RULES.md` | `:426` | record |
| `NIGHTLY.md` | `nightly.yml`'s `ci-full-beta` and `ci-full-main`, `--ref beta` dispatch lines, the probe base | workflow (they move with `nightly.yml`) |
| `NIGHTLY.md` | the runs of named days and commits | record |
| `NORTH-STAR.md` | `:110-114` "The lines", `:119` and `:128` of the loop | rewrite |
| `NORTH-STAR.md` | `:9`, `:36`, `:66`, `:136`, `:203`, `:205` | record (dated reads, the issue table, a consumer's own prerelease line) |
| `DEPENDENTS.md` | `:84-86` "refreshes this table ... on `beta`" | rewrite |
| `DEPENDENTS.md` | two rows of the pin table (one at a revision older than its lock's, one test left out; another with no skip named) | rewrite: made true by `docs/dependents.lock` (the lock's revision and the whole selection; three tests left out, by name) |
| `DEPENDENTS.md` | the consumers' beta-line rows, "a stable caret does not admit a beta prerelease" | both (a consumer's own branches) |
| `DEPENDENTS.md` | the dated sections (2026-11-10, 2026-11-14, 2026-11-27, 2026-11-28), "On the stable line's tree (0.8.x)" | record |
| `DEPENDENTS.md` | "How the checks work": the plan's triggers | workflow |
| `DEPENDENTS.md` | "How the checks work": the semver paragraph (two steps, one a branch's) | rewrite: one step, its rule chosen by the pull request's base (`.github/scripts/semver_rule.sh`), true once the semver step's change (#1234) has landed, which lands ahead of this one |
| `MIGRATION-0.9.md` | `:21` "a break that lands on `beta` ... Every row below is on `beta` today", `:27` "lists on the stable line" and "against `beta` (the error shown)", `:142` "an item `beta` added" | rewrite |
| `MIGRATION-0.9.md` | `:3`, `:22`, `:83`, `:84`, `:127`, `:133`, `:139` | both |
| `MIGRATION-0.9.md` | `:17`, `:131`, `:144`, `:146`, `:148` (measured against `beta` at a named commit and day) | record |
| `releases/README.md` | `:10` "lands on `beta` ... `main` takes it by `git cherry-pick -x` ... fifth class" | rewrite |
| `releases/0.8.6.md` | | record |
| `CHECKPOINT-2026-11-04.md`, `a8/*`, `census/*.json`, `RATCHETS.md:79`, `FIXTURES.md:217`, `duplicate-versions.txt`, `dependents.lock`'s comments | | record or data |
| `public-surface.txt` | `ChainParams::main` | not a line |

`src/lib.rs`: no crate-level doc sentence names a line; nothing there moved.

## The dependents page against its lock

Every row of `docs/dependents.lock` was compared with the pin table: eleven of the twelve repositories' revisions and requirements agreed; one did not (an older revision and a skipped test in the table, a later revision and the whole selection in the lock since 2026-11-28 03:22Z, the committer date read with `gh api`), and another row's three skipped tests were named nowhere in the page. Every requirement of the lock is a registry version, a caret or an exact version (the lock holds no row of a consumer's prerelease line); no row names a git source, a branch or a tag of this repository. `dependents.py plan` with the lock at `0.9.0-beta.13`, `0.9.0` and `0.9.1`: `{"include":[]}` at each, every row skipped (`0.8.12 excludes 0.9.0`).

## The runs

- `cargo test --test front_page` at the tip: 15 passed.
- RED: the base's tree with the test file overlaid, 2 of 14 failed (`every_marked_sentence_is_worked_out_again_from_its_producer` naming F4 and F8, `the_security_policy_names_its_lines_by_version_never_by_branch` naming the three branch sentences and the table).
- F4's producer: `sibling_admits_a_tag` requires the sibling job's push clause that leaves out a branch alone, and refuses a condition that leaves out every push (the tag's call among them), admits named events alone, names a tag or reads the ref otherwise. `the_sibling_condition_must_let_a_tags_call_through` plants six such conditions: the producer of before admitted the one that leaves out every push beside the pull request clause (RED on a scratch copy), and with `(github.event_name != 'push')` planted in a scratch copy's `ci.yml` the producer of before passed F4 and this one refuses it.
- The tip with the manifest at `0.9.0` and at `0.9.1` (a scratch copy, never committed): 13 passed, the two F7 rows failing (`f7_asks_the_semver_step_of_the_line_the_tree_is_on_909`, and `every_marked_sentence_is_worked_out_again_from_its_producer` on F7 alone), the sentence another pull request rewrites; at `0.10.0-beta.1`: 15 passed.

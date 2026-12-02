# fix-375-form: every row of the divergence list states its filing in one of three forms (part of #375)

Base: `beta` at `6d0e5577539a8bf4472f2e0a2eabdea97646f951`. Documents and one test: no file under `src/` moves. The stable line takes emergency fixes only, so this lands on `beta` alone.

## The forms

A row of the root guide's "Known cross-SDK divergences" list whose verdict names another implementation as the one that differs carries a clause `Theirs: <implementation>, <form>`, the form exactly one of:

- `filed: <owner>/<repo>#<number>`, an issue or pull request that exists and is about the row;
- `fixed: <owner>/<repo>@<commit>, <date>` (the merge commit and its date) or `fixed: <owner>/<repo> v<version>, <date>` (the release and its publication date);
- `no public filing`.

A row whose verdict is this crate's own (it differs by choice, or follows one of two references that disagree) carries no filing words: its `Theirs:` clause, where it has one, opens with `none` (five clauses that described the other side's choice without naming a defect took `none; ` before their words). A row naming two implementations carries one clause each.

Every number, commit and release named was read on GitHub on 2026-12-02 (the issue's or pull request's title and state; a pull request's merge commit; a release's publication date; each commit's place before its release tag by a comparison). An issue closed by a change is named by that change (`fixed:`), and so is an issue still open whose row's difference a merged change or a release closed (the lone leaf's, `ts-stack#1460`, by its pull request #1240; the atomic graph's, `go-sdk#396`, by v1.7.4); an issue still open with its row's difference standing, or closed with this row's clause left standing, by `filed:`.

## Counts

`Theirs:` clauses by form, over the 202 rows:

| Form | Before | After |
|---|---:|---:|
| `filed:` | 0 | 28 |
| `fixed:` | 0 | 11 |
| `no public filing` | 41 | 53 |
| `none` (this crate's verdict) | 76 | 81 |
| another form (a number with "filed", "pending", "fixed (...)", a draft, a sentence naming who would file, a description without a form) | 51 | 0 |

Rows with `Ours:` alone and no `Theirs:` clause: 41 before, 40 after (one took a clause for the issue it named inline). A filing word before a row's first `Theirs:` clause (a filing sentence, a `Filings:` list): in 11 rows before by the test's reading, none after; the `Upstream:` sentences beside a clause naming the same issue and the five draft links went with them.

## The rows read with judgement

- `Local key parsing accepts as the`: its verdict is `Ours:`, and it names the reference's written form of an unreduced coordinate as the reference's defect with an issue; it took a `Theirs: ts-stack, filed:` clause for that issue, the inline filing words removed.
- `An offset-0 proof under 100 blocks`: its clause named no implementation (a sentence of who would file); it reads `ts-stack, no public filing`, the reference being the side stricter than the node at the two cells the row states.
- `A script built by hand from chunks`: its clause named no implementation; it reads `ts-stack, no public filing`, the texts the row states differing from the reference's.
- `resolve_by_identity_key returns every admitted identity`: its last sentence named an issue in a filing sentence after its `Theirs: none` clause; that sentence is a `Theirs: ts-stack, filed:` clause now.
- Two rows that stated an issue inline under an `Ours:` verdict (the empty ASM token, the identity record checks' hint residue) lost the inline words, their verdicts being this crate's: the identity residue's issue stays named by the resolver merge's row, which takes it as its filing; the empty ASM token's issue is named by no row now, the row following one of two references that disagree.

## The test

`tests/arch_divergence_filing_form_375.rs`, five tests: the list held to the forms, each form read on sample rows, each refusal on sample rows, the word rule's boundaries, and every module guide's `Theirs:` clauses under `src/` held to the same forms (the rule read's should: RED, 3 faults, on `src/CLAUDE.md`'s #400 note while it said `filing pending`; the note names `go-sdk#402` since, the issue its root row names, both read on GitHub on 2026-12-02). RED on the base: 96 faults over 54 rows. The word rule allows five named phrases where `pending` or `queue` names the code (a held message, an unported policy, the reference's walk, a callback's release); `txQueue` and a test file named `..._pending_432.rs` are no whole word.

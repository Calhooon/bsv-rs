### Docs: the tree keeps the pages something reads; the lane records stay in git

- **What changed.** Of the 737 records under `docs/` (the lane briefs, the censuses, the designs, the measurements, the release notes and four pages beside them) the 495 that no test, tool, workflow, build file or kept page names are gone, 2,885,098 bytes, all of them under `docs/lanes/`; the package ships none of them. A record something names stays where it was.
- **Why.** The tree keeps what a reader or a machine uses. The history of a change is in git and in its pull request: `git log --diff-filter=D -- docs/lanes` names the commit that removed a record, and `git show <that commit>^:<path>` prints it.

Migration: none. No code, public item, wire form, verdict, derivation or error text moves.

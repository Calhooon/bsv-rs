# Hand-written notes of a Release page

`docs/releases/<X.Y.Z>.md` holds what a Release page says that no machine can read from the tree, the run or the published advisories. When the file exists at the tag, `front_pages.py notes` places it at the top of the page, under the kind line, above the generated entries; a page without one is the generated page alone.

- A title line `# bsv-rs X.Y.Z` (dropped from the page; the page has its own title).
- `## In short`: one bold sentence per change a user would notice, in plain words, with the advisory and the issue it closes.
- `## Not changed`: what a reader might expect to have moved and did not.
- `## How it was checked`: the runs behind the release's sentences, by what they were run on.

It lands by its own pull request before the tag, in the tree the tag is cut from, with the other front pages (`RELEASING.md` says how a front page reaches each line that carries the release). It names no figure the page's generated block already carries, and nothing of a draft advisory.

A minor's move has a page of its own beside these notes: [MIGRATION-0.9.md](../MIGRATION-0.9.md), from the newest 0.8 release to 0.9.0.

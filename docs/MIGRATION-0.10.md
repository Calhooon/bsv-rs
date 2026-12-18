# Moving from 0.9 to 0.10

This page lists every change since the newest 0.9 release that the semver tool reads as a break, each with its fix. A change that moves an answer without a compile error is its changelog entry's `Migration:` line, named here beside the break that carries it.

| # | Item | Written on 0.9 | What 0.10 does | Fix | Change |
|---|---|---|---|---|---|
| 1 | the feature `a8-numbers`, a name that does nothing since #1520 | `features = ["a8-numbers"]`, or `--features a8-numbers` | removes the name (0.10 itself, not #1520, which kept it on 0.9 so a manifest naming it still resolves); cargo then refuses it as a feature the package does not have. The crate's own number engine, which the feature once turned on, is what every build runs since #1520 | drop the name; nothing else changes, the build being the one without it | #1520 |

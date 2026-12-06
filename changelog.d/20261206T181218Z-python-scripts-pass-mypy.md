### CI: the repository's Python scripts, but the sibling judge's own two, pass mypy's default checks (#1339)

- **What changed.** The duplicate-versions check names its caught `cargo tree` failure apart from the list of errors it prints, and the mutation runner's table of assembled configurations carries its type, so that mypy's default checks pass on every script under `.github/scripts` but the sibling judge's own two (`sibling_judge.py` and its tests), which follow in a pull request of their own. No script's behaviour moves, and the tests unittest finds are the same.
- **Pinned by.** `mypy .github/scripts --exclude '(^|/)(test_)?sibling_judge\.py$'`, run on the commit; the scripts' own unit tests (`python3 -B -m unittest discover -s .github/scripts`) pass unchanged. Running ruff and mypy on every pull request is a later step of #1339.
- **Migration.** None: no file under `src/` changes. Parity: none, no wire form, verdict, derivation or error text moves.

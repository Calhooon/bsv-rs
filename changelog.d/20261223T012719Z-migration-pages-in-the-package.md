### Documents: the migration pages ship in the package

The changelog sends a caller to `docs/MIGRATION-0.10.md` and `docs/MIGRATION-0.9.md`, and the package on the registry held neither, since it leaves out `docs/`. It now holds every `docs/MIGRATION-*.md` page, beside the changelog; the rest of `docs/` stays out. Nothing of the library moves. `.github/scripts/test_package_size.py` holds the pattern in `Cargo.toml`.

The `dependents` check builds a consumer again: one row of `docs/dependents.lock` follows its consumer's line to `0.10`.

Migration: none.

### Release: the package size gate names the package by the commit's manifest (#1458)

- **What was wrong.** The gate built the package from the commit but named it by the working tree's manifest, so where the two named different versions it looked for a file the build did not write: no package at that path, or an older package of that version left in cargo's target folder, judged in its place.
- **What changed.** `.github/scripts/package_size.py check` reads the package's name and version from the manifest of the commit it packages, the clean worktree of `HEAD`, so a working tree whose `Cargo.toml` names another version judges the package the commit builds. The 0.9.2 entry's citation of the reference's BUMP reader is corrected to the lines it names at its pin (`MerklePath.ts:113,123,125`). No crate code, public item or behaviour changes.
- **Pinned by.** `.github/scripts/test_package_size.py`: a small repository whose working-tree manifest names another version than its commit's is packaged under the commit's name and version; the workspace's lockfile, which the commit does not track, is the one in the package.
- **Migration.** None.

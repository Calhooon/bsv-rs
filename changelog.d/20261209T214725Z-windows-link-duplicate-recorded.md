### Changed: the duplicate versions' list follows hyper-util 0.1.22: a `windows-link` row in, the `core-foundation` row out

- **What was wrong.** hyper-util 0.1.22, published on 2026-12-09, asks system-configuration 0.8 and takes windows-registry 0.101. This crate commits no lockfile, so every resolution since then holds `windows-link` in two lines (0.2 and 0.101) with no row in `docs/duplicate-versions.txt`, and holds `core-foundation` in one line where the list had a row for two. The `deny` step of the `lint` job refuses both, so it failed on every change.
- **What changed.** The list gains the `windows-link` row (graphs `all` and `native`) with its parents and what ends it, loses the `core-foundation` row, and its `base64` row names hyper-util 0.1.22. The totals are the same: 4 rows; 4, 4, 1 and 2 a graph; 8 lines over the rows. No requirement and no feature of the manifest moves.
- **Which tests pin it.** `tests/arch_duplicate_versions_104.rs`, its planted rows now made from the `windows-link` row, and `.github/scripts/duplicate_versions.py` on a fresh lockfile.
- **Migration.** None: no public item and no dependency requirement moves.

### CI: the `workflows` step of `checks` runs shellcheck over the repository's own shell scripts (#1340)

- **What changed.** The `workflows` gate of the required `checks` job runs shellcheck 0.11.0, the binary it already fetches and checks against its SHA-256, over `.github/scripts/*.sh` and `tools/ratchet/run`, beside actionlint's reading of every `run:` block. The optional check SC2312 is off by default in the tool and is not enabled here; `docs/RATCHETS.md`'s shellcheck row says so.
- **Pinned by.** `tests/arch_ci_lines.rs`: the step's lines gain the shellcheck line, and `every_tracked_shell_file_is_read_by_the_workflows_shellcheck_1340` refuses a tracked shell file (by its name or its `#!` line) that the line does not name.
- **Migration.** None: no file under `src/` changes. Parity: none, no wire form, verdict, derivation or error text moves.

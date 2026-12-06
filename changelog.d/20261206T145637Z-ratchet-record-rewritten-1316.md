### Code health: the ratchet's record written again from the tree as it stands (#1316)

- **What was wrong.** The record (`docs/ratchets.json`) still held 29 files over 800 lines with their old limits after the splits of #1187 had taken 27 of them under 800 lines, so a split file could grow back past 800 lines up to its old limit unseen.
- **What changed.** The record is `tools/ratchet/run --record` on the tree at `d08f6623`: `files_over_800` 29 to 2 (`src/auth/transports/http.rs` 1092, `src/wallet/substrates/http_json.rs` 1083), the other six counters as measured before, the mutation floors carried over unchanged; `docs/RATCHETS.md` names the commit. No file under `src/`, no test and no workflow changes, and no answer of the crate changes.
- **What pins it.** CI's `ratchet` step (`tools/ratchet/run --check --against` the base).

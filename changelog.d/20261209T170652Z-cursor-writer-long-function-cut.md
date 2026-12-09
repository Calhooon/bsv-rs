### Code health: the stream cursor's writer cut by extraction (#1320)

- **What was wrong.** `Cursor::to_binary`, the streaming BEEF reader's cursor writer, was longer than the 60 lines the ratchet counts.
- **What changed.** Three contiguous stretches of it move into new private associated functions of `Cursor` in the same file, each called once from the place it left, with no statement reordered and no visibility widened: the BUMP roots and the proven txids are written by `write_index_proofs`, the index's transactions by `write_index_txs`, and the inputs counted, the atomic walk's edges and the outputs wanted by `write_index_edges`; the nested `put_hash` moves unchanged to the module's level. The cursor's bytes do not move. The ratchet's record of functions over 60 lines is lowered for the function cut.
- **Pinned by.** The extraction check (`tools/extract-check`) puts each new function back at its call and finds the base's body token for token; the cursor, BEEF stream and resume tests pass unchanged, and the cursor resume fuzz corpus replays.
- **Migration.** None: no public item, path or answer changes. Parity: none.

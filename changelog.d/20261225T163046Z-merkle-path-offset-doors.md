### Docs: a merkle path's constructors and its binary reader bound a leaf offset differently, a stated row (#1863)

- `docs/DIVERGENCES.md` gains a row, and `tests/merkle_path_offset_doors_1863.rs` a witness, for behaviour this crate has today: `MerklePath::new` and `new_unchecked` build a path whose level-0 leaf offset lies outside the tree its level count describes (at or above 2 to the power of the number of levels) and the path answers from its leaves, where `MerklePath::from_binary` refuses such an offset at the read. The witness pins both answers on one path, written by this crate's own writer. A later minor narrows the constructors to the reader's bound (#1863).

Migration: none.

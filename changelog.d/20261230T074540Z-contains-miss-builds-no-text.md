### Performance: a miss of `MerklePath::contains` allocates nothing (#1917)

- `MerklePath::contains` compares the leaves of level 0 and returns its `bool`. It answered through a lookup that builds an error on a miss, so each `false` wrote the transaction id as text, two heap blocks, and dropped it. Its answers do not change, nor does any error text. `a_miss_of_contains_allocates_nothing_1917` (`tests/merkle_path_contains_miss_heap_1917.rs`) counts the blocks.

Migration: none.

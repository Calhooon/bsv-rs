# Lane fix-pushdrop-alloc: `PushDrop::lock` builds its locking script in one allocation

Base: `beta` at `ed786d9cf55b4a19e1af78f638a23f790ad1d82d`. One function under `src/` changes (`PushDrop::lock_with_key_bytes`, `src/script/templates/pushdrop_key_bytes.rs`); no public item, no byte and no verdict moves. The stable line takes emergency fixes only, so this is on `beta` alone.

## What was slower

A comparison of `beta` at `ed786d9c` against `v0.8.17` over the 86 benchmark rows both carry found one row slower with no decision behind it: `Template Lock/PushDrop::lock (3 fields)` (`benches/script_bench.rs`), about 17 percent.

## The cause, read and counted

`git log v0.8.17..origin/beta -- src/script/templates/pushdrop.rs` names five commits; one touches the lock's path: `e448d0af` (#545), which moved `lock` onto the crate-visible `lock_with_key_bytes` so the wallet sites could push a key's bytes as given. That function built `[key push, OP_CHECKSIG]` in one `vec!`, the fields in a second list by `collect`, pushed the drops onto the second (a reallocation), then extended one list into the other (a second reallocation). The others (`3198b3d8`, `4b0678fa`, `c5deffde`, `96d9c064`) touch the decoders alone.

Allocations of one `lock` of the benchmark's three fields, counted by dhat (`tests/script_pushdrop_lock_one_allocation.rs`):

| Tree | Blocks | How |
|---|---:|---|
| `v0.8.17` | 6 | read from the code: `Vec::new` then seven pushes (blocks of 4, then 8), the key's 33 bytes, three field copies |
| `beta` `ed786d9c` | 8 | counted: the two lists, two reallocations, the key, three field copies |
| this change | 5 | counted: one list sized once, the key, three field copies |

## The change

One `Vec::with_capacity(2 + n + ceil(n / 2))`, filled in the script's own order: the key's push and `OP_CHECKSIG` first for `LockPosition::Before`, then the fields and the drops (`add_drop_operations`, unchanged), then the key's push and `OP_CHECKSIG` for `LockPosition::After`.

## The tests

- `the_lock_writes_the_same_bytes_at_both_positions_with_and_without_a_signature`: the script's bytes at both positions, with three fields, with a 71-byte signature field after them, and with no field; written and green on the base first, green after.
- `a_three_field_lock_builds_its_chunk_list_in_one_allocation_545`: 5 blocks at each position; RED on the base (`total_blocks: 8`), green after.

## Measured on this host

An Apple M5 Max, not quiet: a one-minute load of 4.1 to 5.3 during the runs. The bench binary of each tree built once, then run three times each, interleaved (`--bench 'PushDrop::lock'`), Criterion's median of each run:

| Run | Base (ns) | After (ns) |
|---|---:|---:|
| 1 | 169.99 | 118.27 |
| 2 | 174.55 | 126.38 |
| 3 | 172.99 | 117.01 |
| median | 172.99 | 118.27 |

The quiet host's figure is taken from the pushed head.

## The class

`git diff v0.8.17 origin/beta -- src/script/` read for `extend`, `append`, `concat`, `collect` and `vec!` into a list that becomes a script:

| Site | Verdict |
|---|---|
| `templates/pushdrop_key_bytes.rs` `lock_with_key_bytes` | same shape: mended here |
| `templates/p2pk.rs`, `p2pkh.rs` `lock` | not of this shape: one `vec!` literal of the final chunks, unchanged since `v0.8.17` |
| `templates/multisig.rs` `lock`, `lock_from_keys` | not of this shape: one `Vec::with_capacity(n + 3)`; the change since `v0.8.17` reads the keys by `as_chunks` alone |
| `templates/rpuzzle.rs` `lock` | not of this shape: one `vec!` then pushes, unchanged since `v0.8.17`, its benchmark row did not move |
| `templates/pushdrop_wallet.rs` `fields.concat()` | not of this shape: the data the wallet signs, one allocation, as the reference sends it |
| `script.rs` `write_script` | not of this shape: one `extend` of the held list, the same as `v0.8.17`'s |
| `chunk_budget.rs` and the parsers | not of this shape: one list grown by push as the walk reads, as before |
| the remaining hits | test modules |

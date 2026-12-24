### Docs: the toolbox's row follows its line to 0.11, and the named budget's count is a stated difference

`docs/dependents.lock`'s row for the toolbox moves to the tip of its `beta`, `97c63968`, which asks `0.11.1`: the first consumer on this line, so the `dependents` check builds and tests one against every change again. No code of the crate changes.

Migration: none.

### Notes: cross-SDK parity

Under a named memory budget this crate counts, since 0.11.0, each stack element's own bytes and 32 bytes for holding it, a header for each chunk of the scripts (32 bytes, 16 where pointers are 32 bits wide), and a step's working memory, both stacks together, under one figure. This counts the same named figure differently from the reference's `memoryLimit` (`ts-stack@57c5f130` `packages/sdk/src/script/Spend.ts:437-464,512-516,751-758`), so a spend valid under some figure may be declined here and need a larger one: of 100-byte copies, 16 MiB holds about 93,000 here. The decline is a resource limit, never a verdict on the script, and a larger figure admits the spend. A new row of `docs/DIVERGENCES.md` states it, with its witness in `tests/resource_limits.rs`, `a_named_budget_of_100_100_bytes_declines_what_180_164_bytes_keeps`.

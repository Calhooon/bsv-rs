//! The chunk-materialisation memory budget: the parse (over the cursor's
//! walk, `cursor.rs`) that charges one
//! `ScriptChunk`'s header (several times an opcode's own byte) against a
//! budget and refuses BEFORE the push that would exceed it, so a many-opcode
//! script's chunk-header memory is bounded by the budget in force. The push
//! DATA copied into the chunks is `try_reserve`d but NOT charged (it is ≤ the
//! input's own bytes, which the caller bounds), so a token whose single field
//! is large by rule still parses. `Script`'s doors route through
//! [`parse_chunks_within`]: the lazy accessors and the mutating doors with no
//! ceiling (they read the whole script), the bounded doors
//! (`chunks_within`, `chunks_checked`, `Script::chunks_bounded`) with a
//! ceiling, declining past it and never answering a shorter list.

use super::chunk::ScriptChunk;
use super::cursor::{next_op, next_op_unfolded};
use super::evaluation_error::{ScriptResource, ScriptResourceLimit};

/// The default ceiling on the chunk-HEADER memory a `Script` materialisation
/// may hold: `size_of::<ScriptChunk>()` per chunk (a 32-byte header native per
/// one-byte opcode), the larger part of the parse. Applied at the template
/// and token decoders, which DECLINE past it (a resource class never read as
/// invalid), and as the floor of a `Spend`'s chunk budget when the caller sets
/// a `memory_limit`. The infallible accessors apply no ceiling. `Spend`
/// construction with no `memory_limit` is uncapped (as the default mode's
/// stack budget is uncapped). The charge counts chunks; the vector's capacity
/// grows by doubling, so the memory held may reach twice the charged figure.
/// 32 MB of headers
/// is ~1,000,000 chunks native / ~2,000,000 wasm, far above the largest canonical
/// policy script (500 KB, so ≤500,000 chunks) or token (≤6 fields).
pub(crate) const DEFAULT_CHUNK_HEADER_LIMIT: usize = 32_000_000;

/// Charges one chunk's header (`unit` bytes) against `budget` and reserves the
/// slot, refused BEFORE the push: `Some(limit)` when the charge would exceed
/// the budget or the reservation fails (rule 5: every refusal before the
/// allocation it would need).
fn reserve_chunk(
    chunks: &mut Vec<ScriptChunk>,
    header_mem: &mut usize,
    unit: usize,
    budget: usize,
) -> Option<ScriptResourceLimit> {
    *header_mem = header_mem.saturating_add(unit);
    if *header_mem > budget || chunks.try_reserve(1).is_err() {
        return Some(ScriptResourceLimit {
            resource: ScriptResource::ElementSize,
            limit: budget as u64,
            attempted: *header_mem as u64,
            work_spent: None,
        });
    }
    None
}

/// Copies a push's data fallibly (`try_reserve_exact`): the data is ≤ the
/// input's own bytes and NOT charged against the chunk-header budget, but a
/// genuine allocator refusal is a stop, not a panic. On such a refusal,
/// `attempted` is the header memory charged plus the data's length, the bytes
/// the walk asked for.
fn copy_push_data(
    src: &[u8],
    budget: usize,
    header_mem: usize,
) -> Result<Vec<u8>, ScriptResourceLimit> {
    let mut data = Vec::new();
    data.try_reserve_exact(src.len())
        .map_err(|_| ScriptResourceLimit {
            resource: ScriptResource::ElementSize,
            limit: budget as u64,
            attempted: (header_mem as u64).saturating_add(src.len() as u64),
            work_spent: None,
        })?;
    data.extend_from_slice(src);
    Ok(data)
}

/// The chunk parse ([`super::Script::parse_chunks`]'s core), charging
/// `size_of::<ScriptChunk>()` of header memory per chunk against `header_budget`
/// and refusing BEFORE the push that would exceed it. The walk is the cursor's
/// (`cursor::next_op`, the crate's one walk over a script's bytes, #601 step
/// 6): this function decides no instruction boundary, it charges, reserves and
/// copies what the cursor yields, in that order for each instruction. `fold`
/// is the reference's `#parseChunks` fold of a top-level `OP_RETURN`
/// (`Script.ts:608-611`), off for the node's `GetOp`. Returns the chunks parsed
/// and `Some` when it stopped
/// early: the bounded doors (`chunks_within`) turn it into a decline and drop
/// the partial walk; with no ceiling (`usize::MAX`) only an allocator refusal
/// stops it, which the accessors treat as the allocation failure it is.
pub(crate) fn parse_chunks_within(
    bytes: &[u8],
    fold: bool,
    header_budget: usize,
) -> (Vec<ScriptChunk>, Option<ScriptResourceLimit>) {
    // The fold is chosen once, before the walk: each setting has a loop of its
    // own, so no instruction of a long script tests it (the no-data arm's loop
    // is the parse's hot loop; #601 step 6's measurement read it 15 percent
    // slower at one placement of the code and level at another).
    if fold {
        parse_walk::<true>(bytes, header_budget)
    } else {
        parse_walk::<false>(bytes, header_budget)
    }
}

/// [`parse_chunks_within`]'s walk for one setting of the fold, `FOLD`.
fn parse_walk<const FOLD: bool>(
    bytes: &[u8],
    header_budget: usize,
) -> (Vec<ScriptChunk>, Option<ScriptResourceLimit>) {
    let unit = core::mem::size_of::<ScriptChunk>();
    let mut chunks: Vec<ScriptChunk> = Vec::new();
    let mut header_mem: usize = 0;
    let mut pos = 0;
    let mut depth = 0i32;

    loop {
        let read = if FOLD {
            next_op(bytes, pos, &mut depth)
        } else {
            next_op_unfolded(bytes, pos, &mut depth)
        };
        let Some(op) = read else {
            break;
        };
        // In each arm the header is charged and its slot reserved before the
        // chunk is written, and before any byte of a push is copied, so a
        // refusal comes before the allocation it would need.
        match op.data {
            // An instruction that carries no data is its opcode alone: its
            // chunk is written directly, so no data vector is built or moved
            // for it (the common instruction of a long script).
            None => {
                if let Some(limit) =
                    reserve_chunk(&mut chunks, &mut header_mem, unit, header_budget)
                {
                    return (chunks, Some(limit));
                }
                chunks.push(ScriptChunk::new_opcode(op.op));
            }
            // The cursor's range lies inside the script (`pos < next <=
            // length`), so `get` always answers; an empty slice is what a
            // range that did not would copy, never a panic.
            Some(range) => {
                if let Some(limit) =
                    reserve_chunk(&mut chunks, &mut header_mem, unit, header_budget)
                {
                    return (chunks, Some(limit));
                }
                let src = bytes.get(range).unwrap_or(&[]);
                match copy_push_data(src, header_budget, header_mem) {
                    Ok(data) => chunks.push(ScriptChunk::new(op.op, Some(data))),
                    Err(limit) => return (chunks, Some(limit)),
                }
            }
        }
        pos = op.next;
    }

    (chunks, None)
}

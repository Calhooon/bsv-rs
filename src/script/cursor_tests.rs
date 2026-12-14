#![cfg(test)]
//! The walker-equivalence property for [`cursor`](super) (step 1 of #601).
//!
//! `next_op`'s instruction sequence, `count_from`'s count and `push_only`'s
//! verdict agree with the chunk parse (`Script::chunks`, `is_push_only`) over
//! every byte string, and the `truncated` bit sits on the instruction
//! `Script::truncated_push` names. The chunk parse is the oracle the flag-off
//! verify path keeps; this property is the standing anti-drift binding while the
//! walker and the chunk parse coexist (design section 5). It is RED before
//! `cursor.rs` exists (compile error: the walker is not defined).

use super::{count_from, next_op, push_only};
use crate::script::op::{
    OP_1, OP_16, OP_CODESEPARATOR, OP_ENDIF, OP_IF, OP_NOTIF, OP_PUSHDATA1, OP_PUSHDATA2,
    OP_PUSHDATA4, OP_RETURN, OP_VERIF, OP_VERNOTIF,
};
use crate::script::Script;

/// One instruction as `(opcode, push data)`, the shape the chunk parse yields
/// (`ScriptChunk::op`, `ScriptChunk::data`).
type OpData = (u8, Option<Vec<u8>>);

/// `next_op` walked to the end: the `(op, data_bytes)` of each instruction in
/// order, the index of the first instruction the walk flags `truncated`, and
/// the `(position, depth)` each instruction was read at.
fn walk(bytes: &[u8]) -> (Vec<OpData>, Option<usize>, Vec<(usize, i64)>) {
    let mut pos = 0usize;
    let mut depth = 0i64;
    let mut ops = Vec::new();
    let mut truncated = None;
    let mut starts = Vec::new();
    let mut index = 0usize;
    loop {
        let at_depth = depth;
        let Some(op) = next_op(bytes, pos, &mut depth) else {
            break;
        };
        starts.push((pos, at_depth));
        assert!(op.next > pos, "next_op did not advance past pos {pos}");
        let data = op.data.clone().map(|range| bytes[range].to_vec());
        if op.truncated {
            assert_eq!(
                op.next,
                bytes.len(),
                "a truncated push did not end the walk"
            );
        }
        if op.truncated && truncated.is_none() {
            truncated = Some(index);
        }
        ops.push((op.op, data));
        pos = op.next;
        index += 1;
    }
    (ops, truncated, starts)
}

/// The equivalence property on one byte string: the walker agrees with the
/// chunk parse on the instruction sequence, the instruction count, the
/// push-only verdict and the truncated-push index.
fn assert_equivalent(bytes: &[u8]) {
    let Ok(script) = Script::from_binary(bytes) else {
        panic!("Script::from_binary refused {bytes:02x?}");
    };
    let chunks: Vec<OpData> = script
        .chunks()
        .iter()
        .map(|chunk| (chunk.op, chunk.data.clone()))
        .collect();
    let (ops, truncated, starts) = walk(bytes);

    assert_eq!(ops, chunks, "op/data sequence drifted on {bytes:02x?}");
    assert_eq!(
        ops.len(),
        count_from(bytes, 0, 0),
        "count drifted on {bytes:02x?}"
    );
    // `count_from` from every instruction boundary with the depth the walk
    // carried there (a stride of them on a long script, the last always).
    let stride = (starts.len() / 256).max(1);
    let last = starts.len().saturating_sub(1);
    for (k, &(start, at_depth)) in starts.iter().enumerate() {
        if k % stride == 0 || k == last {
            assert_eq!(
                count_from(bytes, start, at_depth),
                chunks.len() - k,
                "count_from drifted at instruction {k} on {bytes:02x?}"
            );
        }
    }
    assert_eq!(
        push_only(bytes),
        script.is_push_only(),
        "push_only drifted on {bytes:02x?}"
    );
    assert_eq!(
        truncated,
        script.truncated_push(),
        "truncated index drifted on {bytes:02x?}"
    );
}

/// A deterministic `SplitMix64`, so the generated corpus is reproducible and the
/// test is hermetic (no rng crate, no files, no clock).
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() & 0xff) as u8
    }
}

#[test]
fn the_curated_edge_cases_agree_with_the_chunk_parse() {
    let cases: &[&[u8]] = &[
        // Empty and single opcodes.
        &[],
        &[0x00],      // OP_0 carries no data
        &[0x4f],      // OP_1NEGATE
        &[OP_1],      // OP_1
        &[OP_16],     // OP_16
        &[0x61],      // OP_NOP, not push-only
        &[OP_RETURN], // a top-level OP_RETURN, last byte: folded, no data
        // Top-level OP_RETURN folding the rest as data.
        &[OP_RETURN, 0xaa, 0xbb, 0xcc],
        &[OP_1, OP_RETURN, 0xaa, 0xbb],
        // OP_RETURN below the top level is a plain opcode (the walk continues).
        &[OP_IF, OP_RETURN, 0xaa],
        &[OP_IF, OP_ENDIF, OP_RETURN, 0xaa], // back to depth 0: folded
        // #634: a stray OP_ENDIF drives the depth negative, so the OP_RETURN is
        // not folded and `68 6a 51` is three chunks.
        &[OP_ENDIF, OP_RETURN, OP_1],
        // Each conditional opcode raises the depth, so the OP_RETURN after it is
        // not folded; back at depth 0 it is.
        &[OP_NOTIF, OP_RETURN, OP_1],
        &[OP_VERIF, OP_RETURN, OP_1],
        &[OP_VERNOTIF, OP_RETURN, OP_1],
        &[OP_VERIF, OP_ENDIF, OP_RETURN, OP_1],
        // Complete direct pushes, with and without a trailing opcode.
        &[0x03, 0xaa, 0xbb, 0xcc],
        &[0x03, 0xaa, 0xbb, 0xcc, OP_1],
        // Truncated direct pushes (declare more than the script holds).
        &[0x01],
        &[0x05, 0xaa, 0xbb],
        &[0x4b], // declares 75 bytes, holds none
        // PUSHDATA1: missing length byte, empty, partial and complete.
        &[OP_PUSHDATA1],
        &[OP_PUSHDATA1, 0x00],
        &[OP_PUSHDATA1, 0x03],
        &[OP_PUSHDATA1, 0x03, 0xaa],
        &[OP_PUSHDATA1, 0x03, 0xaa, 0xbb, 0xcc],
        &[OP_PUSHDATA1, 0x03, 0xaa, 0xbb, 0xcc, OP_1],
        // PUSHDATA2: missing/partial length bytes, empty, partial and complete.
        &[OP_PUSHDATA2],
        &[OP_PUSHDATA2, 0x01],
        &[OP_PUSHDATA2, 0x02, 0x00],
        &[OP_PUSHDATA2, 0x02, 0x00, 0xaa],
        &[OP_PUSHDATA2, 0x02, 0x00, 0xaa, 0xbb],
        &[OP_PUSHDATA2, 0xff, 0xff], // declares 65535, holds none
        // PUSHDATA4: partial length bytes, complete, and the u32::MAX overflow
        // the push-bounds arithmetic must not wrap.
        &[OP_PUSHDATA4],
        &[OP_PUSHDATA4, 0x02, 0x00, 0x00],
        &[OP_PUSHDATA4, 0x02, 0x00, 0x00, 0x00],
        &[OP_PUSHDATA4, 0x02, 0x00, 0x00, 0x00, 0xaa, 0xbb],
        &[OP_PUSHDATA4, 0xff, 0xff, 0xff, 0xff],
        // PUSHDATA4 lengths whose third and fourth bytes alone exceed the
        // script, so a length read from its two low bytes would be complete.
        &[OP_PUSHDATA4, 0x01, 0x00, 0x01, 0x00, 0xaa, 0xbb],
        &[OP_PUSHDATA4, 0x01, 0x00, 0x00, 0x01, 0xaa, 0xbb],
        // A P2PKH locking script (a real-world shape).
        &[
            0x76, 0xa9, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88,
            0xac,
        ],
    ];
    for case in cases {
        assert_equivalent(case);
    }
}

#[test]
fn every_one_and_two_byte_script_agrees() {
    for a in 0u16..=0xff {
        assert_equivalent(&[a as u8]);
        for b in 0u16..=0xff {
            assert_equivalent(&[a as u8, b as u8]);
        }
    }
}

#[test]
fn every_direct_push_at_every_truncation_offset_agrees() {
    // Each direct-push opcode (0x01..=0x4b) with 0..=declared+1 data bytes, so
    // every push is seen complete, cut short by one and cut short entirely, and
    // again with a trailing opcode after a complete push.
    for op in 0x01u8..OP_PUSHDATA1 {
        let declared = op as usize;
        for have in 0..=(declared + 1) {
            let mut bytes = vec![op];
            bytes.resize(1 + have, 0xab);
            assert_equivalent(&bytes);
            let mut with_tail = bytes.clone();
            with_tail.push(OP_1);
            assert_equivalent(&with_tail);
        }
    }
}

#[test]
fn pushdata_headers_at_every_truncation_offset_agree() {
    // PUSHDATA1/2/4 with the length bytes present in part or whole and the data
    // present in part or whole, each followed by nothing and by a trailing op.
    let lengths: &[usize] = &[0, 1, 2, 3, 75, 76, 255, 256];
    for &(op, header) in &[(OP_PUSHDATA1, 1usize), (OP_PUSHDATA2, 2), (OP_PUSHDATA4, 4)] {
        for &declared in lengths {
            // Build the full length-byte header (little-endian).
            let mut full = vec![op];
            for i in 0..header {
                full.push(((declared >> (8 * i)) & 0xff) as u8);
            }
            // The header cut short at every offset (no data yet).
            for cut in 0..=header {
                assert_equivalent(&full[..=cut]);
            }
            // The data present from none up to a little past the declared count
            // (capped so the test stays small for the large declarations).
            let data_cap = declared.min(8);
            for have in 0..=(data_cap + 1) {
                let mut bytes = full.clone();
                bytes.resize(full.len() + have, 0xcd);
                assert_equivalent(&bytes);
                let mut with_tail = bytes.clone();
                with_tail.push(OP_1);
                assert_equivalent(&with_tail);
            }
        }
    }
}

#[test]
fn op_return_and_conditional_depth_edges_agree() {
    // OP_RETURN folded, not folded under a conditional, re-folded at depth 0,
    // and left unfolded by a negative depth, at several lengths of trailing
    // data and with interleaved conditional opcodes.
    let frames: &[&[u8]] = &[
        &[OP_IF, OP_IF, OP_ENDIF, OP_RETURN, 0xaa],
        &[OP_IF, OP_ENDIF, OP_ENDIF, OP_RETURN, 0xaa], // depth -1 at OP_RETURN
        &[
            OP_ENDIF, OP_ENDIF, OP_IF, OP_IF, OP_ENDIF, OP_ENDIF, OP_RETURN,
        ],
        &[OP_RETURN, OP_IF, OP_ENDIF, OP_RETURN], // the first folds the rest
        &[0x02, 0xaa, 0xbb, OP_RETURN, 0x01, 0x02, 0x03],
    ];
    for frame in frames {
        assert_equivalent(frame);
    }
}

#[test]
fn a_code_separator_at_the_first_middle_and_last_position_agrees() {
    // At step 1 the cursor reads OP_CODESEPARATOR as the one-byte opcode it is
    // (its scriptCode effect is the interpreter's, a later step); the walk must
    // still yield it as a single instruction wherever it sits. A push on each
    // side checks the separator does not disturb the surrounding decode.
    let cases: &[&[u8]] = &[
        &[OP_CODESEPARATOR],
        &[OP_CODESEPARATOR, 0x01, 0xaa, OP_1],       // first
        &[0x01, 0xaa, OP_CODESEPARATOR, 0x01, 0xbb], // middle
        &[0x02, 0xaa, 0xbb, OP_1, OP_CODESEPARATOR], // last
        &[OP_CODESEPARATOR, OP_CODESEPARATOR, OP_CODESEPARATOR],
        &[OP_CODESEPARATOR, OP_RETURN, 0xaa], // before a folded return
    ];
    for case in cases {
        assert_equivalent(case);
    }
}

#[test]
fn count_from_names_the_chunk_count_at_a_top_level_op_return() {
    // Row 14: the folded top-level OP_RETURN is the last chunk, so the whole
    // script's instruction count equals its chunk count, and the walk from the
    // OP_RETURN's own byte yields exactly one instruction (the fold) and nothing
    // after it. A later error's pc is set from this count on the Bytes path.
    let bytes = [OP_1, OP_1, OP_RETURN, 0xaa, 0xbb, 0xcc];
    let Ok(script) = Script::from_binary(&bytes) else {
        panic!("Script::from_binary refused {bytes:02x?}");
    };
    assert_eq!(count_from(&bytes, 0, 0), script.chunks().len());
    assert_eq!(count_from(&bytes, 0, 0), 3);
    // From the OP_RETURN's byte (index 2), one folded instruction, no rest.
    assert_eq!(count_from(&bytes, 2, 0), 1);
    // The fold is the last instruction: nothing is yielded past it.
    assert_eq!(count_from(&bytes, bytes.len(), 0), 0);
}

#[test]
fn count_from_carries_the_depth_it_is_given() {
    // Design row 14 (`docs/a8/design-601-read-in-place.md`): the walk after an
    // OP_RETURN the lexical fold did not take. From
    // byte 2 at depth 1 (inside the OP_IF) the OP_RETURN is a plain opcode and
    // the walk reads two instructions; at depth 0 it folds the rest into one.
    let bytes = [OP_IF, OP_RETURN, OP_RETURN, OP_1];
    assert_eq!(count_from(&bytes, 2, 1), 2);
    assert_eq!(count_from(&bytes, 2, 0), 1);
}

#[test]
fn a_deterministic_random_corpus_agrees() {
    // Uniformly random byte strings (every byte value equally likely): 20,000
    // up to 300 bytes, then 1,000 up to 4 KiB, exercising the walker on shapes
    // the curated cases do not reach.
    let mut rng = SplitMix64(0x0601_0601_0601_0601);
    for _ in 0..20_000 {
        let len = (rng.next_u64() % 300) as usize;
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            bytes.push(rng.byte());
        }
        assert_equivalent(&bytes);
    }
    for _ in 0..1_000 {
        let len = (rng.next_u64() % 4097) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        assert_equivalent(&bytes);
    }
}

#[test]
fn a_many_opcode_script_too_long_for_a_small_buffer_agrees() {
    // A script far longer than a small stack buffer, all one-byte opcodes, then
    // the same with a large complete push, so the walk is seen over a script
    // that no small fixed buffer could hold.
    let mut bytes = vec![0x61u8; 70_000]; // OP_NOP x N
    assert_equivalent(&bytes);
    bytes.clear();
    bytes.push(OP_PUSHDATA2);
    bytes.push(0x00);
    bytes.push(0x01); // declares 256 bytes
    bytes.resize(3 + 256, 0xee);
    bytes.push(OP_1);
    assert_equivalent(&bytes);
}

#[test]
fn the_fuzz_door_reports_the_walk_the_chunk_parse_reads() {
    // `walk_for_test` and `push_only_for_test`, the fuzz crate's door: each
    // step's opcode, data, truncated bit and instructions left agree with the
    // chunk parse, on a complete script, a truncated push, a folded OP_RETURN
    // and a conditional before it.
    use super::{push_only_for_test, walk_for_test};
    let cases: [&[u8]; 6] = [
        &[],
        &[OP_1, 0x02, 0xaa, 0xbb, OP_16],
        &[OP_1, OP_PUSHDATA2, 0x05, 0x00, 0xcc],
        &[OP_1, OP_RETURN, 0xde, 0xad],
        &[OP_IF, OP_RETURN, OP_ENDIF, OP_RETURN, OP_1],
        &[OP_CODESEPARATOR, OP_1],
    ];
    for bytes in cases {
        let script = Script::from_binary(bytes).unwrap_or_else(|_| panic!("{bytes:02x?}"));
        let chunks = script.chunks();
        let steps = walk_for_test(bytes);
        assert_eq!(steps.len(), chunks.len(), "{bytes:02x?}");
        for (k, ((op, data, truncated, left), chunk)) in steps.iter().zip(chunks.iter()).enumerate()
        {
            assert_eq!(*op, chunk.op, "{bytes:02x?} at {k}");
            assert_eq!(
                data.clone().map(|range| bytes[range].to_vec()),
                chunk.data,
                "{bytes:02x?} at {k}"
            );
            assert_eq!(
                *truncated,
                script.truncated_push() == Some(k),
                "{bytes:02x?} at {k}"
            );
            assert_eq!(*left, chunks.len() - k, "{bytes:02x?} at {k}");
        }
        assert_eq!(
            push_only_for_test(bytes),
            script.is_push_only(),
            "{bytes:02x?}"
        );
    }
    assert!(push_only_for_test(&[OP_1, 0x01, 0xaa]));
    assert!(!push_only_for_test(&[OP_1, OP_CODESEPARATOR]));
}

#[test]
fn the_unfolded_parse_is_the_folded_parse_below_the_top_level_601() {
    // `parse_chunks_within` with the fold off reads through
    // `next_op_unfolded` (#601 step 6). A script under more open conditionals
    // than it can close is never at lexical depth 0, so the folded parse of
    // `OP_IF`s then the script, past those `OP_IF`s, is its unfolded parse.
    use crate::script::chunk_budget::parse_chunks_within;
    let cases: [&[u8]; 8] = [
        &[],
        &[OP_RETURN],
        &[OP_RETURN, 0x02, 0xaa, 0xbb, OP_1],
        &[OP_1, OP_RETURN, OP_RETURN, 0x4c],
        &[OP_ENDIF, OP_ENDIF, OP_RETURN, OP_IF, OP_RETURN, 0x01],
        &[OP_IF, OP_RETURN, OP_ENDIF, OP_RETURN, 0x05, 0x01],
        &[OP_RETURN, OP_PUSHDATA2, 0xff],
        &[OP_PUSHDATA4, 0xff, 0xff, 0xff, 0xff, OP_RETURN],
    ];
    for bytes in cases {
        let (unfolded, stopped) = parse_chunks_within(bytes, false, usize::MAX);
        assert!(stopped.is_none());
        let opened = bytes.len() + 1;
        let mut under = vec![OP_IF; opened];
        under.extend_from_slice(bytes);
        let (folded, stopped) = parse_chunks_within(&under, true, usize::MAX);
        assert!(stopped.is_none());
        assert_eq!(unfolded, folded[opened..], "on {bytes:02x?}");
        // With the fold off an OP_RETURN never carries data.
        assert!(unfolded
            .iter()
            .all(|chunk| chunk.op != OP_RETURN || chunk.data.is_none()));
    }
    // And the fold on reads the same bytes otherwise: the rest is one chunk.
    let (folded, _) = parse_chunks_within(&[OP_RETURN, 0x02, 0xaa, 0xbb, OP_1], true, usize::MAX);
    assert_eq!(folded.len(), 1);
    let (unfolded, _) =
        parse_chunks_within(&[OP_RETURN, 0x02, 0xaa, 0xbb, OP_1], false, usize::MAX);
    assert_eq!(unfolded.len(), 3);
}

/// The text of `fn <name>` in `source`, from its signature to the closing
/// brace at the start of a line: a shape pin's reach.
fn fn_text<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source
        .find(&format!("fn {name}"))
        .unwrap_or_else(|| panic!("fn {name} not found"));
    let len = source[start..]
        .find("\n}\n")
        .unwrap_or_else(|| panic!("fn {name} has no closing brace"));
    &source[start..start + len]
}

#[test]
fn the_parse_chooses_the_fold_once_before_its_walk_601() {
    // Remedy (a) of #601 step 6's third measurement: the chunk parse's hot
    // loop (an instruction that carries no data) tests no runtime fold. The
    // fold is a const parameter of the walk, chosen once by
    // `parse_chunks_within`; a later edit that reads the `fold` argument
    // inside the loop puts the test back on every instruction.
    let source = include_str!("chunk_budget.rs");
    let walk = fn_text(source, "parse_walk<const FOLD: bool>");
    assert!(walk.contains("if FOLD {"), "{walk}");
    assert!(
        !walk.replace("next_op_unfolded", "").contains("fold"),
        "the walk reads a runtime fold: {walk}"
    );
    let door = fn_text(source, "parse_chunks_within");
    assert!(door.contains("parse_walk::<true>"), "{door}");
    assert!(door.contains("parse_walk::<false>"), "{door}");
}

#[test]
fn the_top_level_fold_is_a_cold_arm_601() {
    // Remedy (c) of #601 step 6's third measurement: the top-level
    // `OP_RETURN` fold is built in a cold function of its own, so the walk
    // keeps it a branch; inline in `read_op`, its two next positions were a
    // select every `OP_RETURN` below the top level waited on (`truncated_push`
    // over 10,000 of them inside one `OP_IF` read 20.7 percent slower).
    let source = include_str!("cursor.rs");
    let read = fn_text(source, "read_op");
    assert!(
        read.contains("return Some(fold_return(length, body));"),
        "{read}"
    );
    assert!(
        !read.contains("next: length"),
        "the fold is built inline: {read}"
    );
    let at = source.find("fn fold_return").expect("the fold's arm");
    let head = &source[source[..at].rfind("///").unwrap_or(0)..at];
    assert!(
        head.contains("#[cold]"),
        "the fold's arm is not cold: {head}"
    );
}

#[test]
fn each_conditional_moves_the_depth_by_its_rule_601() {
    // The lexical IF depth read from the range test's offset: up for the four
    // openers, none for OP_ELSE, down for OP_ENDIF, and none for the bytes on
    // either side of the range or for an OP_RETURN below the top level.
    use crate::script::op::{
        OP_ELSE, OP_ENDIF, OP_IF, OP_NOTIF, OP_RETURN, OP_VERIF, OP_VERIFY, OP_VERNOTIF,
    };
    let rule: [(u8, i64); 9] = [
        (OP_IF - 1, 0),
        (OP_IF, 1),
        (OP_NOTIF, 1),
        (OP_VERIF, 1),
        (OP_VERNOTIF, 1),
        (OP_ELSE, 0),
        (OP_ENDIF, -1),
        (OP_VERIFY, 0),
        (OP_RETURN, 0),
    ];
    for (op, change) in rule {
        for start in [-3i64, -1, 1, 5] {
            let mut depth = start;
            let read = next_op(&[op], 0, &mut depth).expect("one instruction");
            assert_eq!(depth, start + change, "opcode {op:#04x} at depth {start}");
            assert_eq!((read.op, read.data, read.next), (op, None, 1));
        }
    }
}

/// The lexical IF depth counts past the 32-bit boundary without overflow, as
/// the reference counts it with a number (`#parseChunks`, `Script.ts:599-631`).
/// Seeded at the signed 32-bit maximum, two `OP_IF` carry the depth across the
/// boundary and the walk still names both instructions; a 32-bit accumulator
/// overflowed on the crossing. `as _` adapts the seed to the depth's width.
#[test]
fn the_lexical_depth_counts_past_the_32_bit_boundary_1636() {
    use crate::script::op::OP_IF;
    assert_eq!(count_from(&[OP_IF, OP_IF], 0, i32::MAX.into()), 2);
}

#[test]
fn the_conditionals_are_one_range_test_601() {
    // The last slow cell of #601 step 6's fifth measurement: tested opener by
    // opener and OP_ENDIF apart, an OP_ENDIF took three taken branches back to
    // back before its chunk, and `chunks()` over alternating OP_IF/OP_ENDIF read
    // about 10 percent slower than before step 6. The six conditional opcodes
    // are one range test whose arm moves the depth with no branch and writes
    // their chunk, ahead of OP_RETURN's test; a later edit that tests OP_ENDIF
    // apart, or puts the fold's test back ahead of the range, fails here.
    let source = include_str!("cursor.rs");
    let read = fn_text(source, "read_op");
    let range = read
        .find("let k = u32::from(op).wrapping_sub(u32::from(OP_IF));")
        .unwrap_or_else(|| panic!("no range test: {read}"));
    assert!(
        read.contains("if k <= u32::from(OP_ENDIF - OP_IF) {"),
        "{read}"
    );
    let ret = read
        .find("if op == OP_RETURN {")
        .unwrap_or_else(|| panic!("no OP_RETURN test: {read}"));
    assert!(
        range < ret,
        "OP_RETURN is tested ahead of the range: {read}"
    );
    // The depth's change is read from one 32-bit word that a walk's entry
    // builds in one move: a 64-bit table took three, which a walk of a
    // one-instruction script paid at every call (the `OP_PUSHDATA4` length cut
    // under `truncated_push()` read 14.5 percent slower than before step 6).
    assert!(
        read.contains("const DELTA: u32 = 0x5530_0000;"),
        "the depth's change is not the one-move word: {read}"
    );
    let code: String = read
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !code.contains("== OP_ENDIF")
            && !code.contains("*depth -= 1")
            && !code.contains("*depth += 1"),
        "a conditional is tested apart: {read}"
    );
}

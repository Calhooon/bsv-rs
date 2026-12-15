//! #601 step 6: the chunk parse stands on the cursor, and reads what it read
//! before.
//!
//! `Script`'s chunk parse (`chunks`, `chunks_bounded`) and `truncated_push`
//! were two hand-written walks over a script's bytes until step 6 of #601
//! rebuilt them on the crate's one cursor (`src/script/cursor.rs`). The walks
//! as they stood before that step are kept arm for arm, as the oracle
//! (`oracle_parse`, `oracle_truncated`; a chunk held as its opcode and its
//! bytes, the allocator's refusals left out), in a file that shares no code with
//! the crate (`fuzz/fuzz_targets/support/chunk_walk_before_601.rs`, which the
//! fuzz target `fuzz_script_parse_before` reads too); this file holds the public doors to
//! them on every byte string it can find: the same chunks, the same truncated
//! push, and under a chunk-header budget the same answer or the same decline
//! with the same figures. The byte strings: the script vectors of
//! `tests/vectors/`, the conformance corpus's script domain when
//! `BSV_CONFORMANCE_DIR` names it, the checked-in fuzz corpora of the six
//! script targets, every byte string of one and two bytes, every push form cut
//! at every offset, and a seeded generated run.
//!
//! Built beside the unstable `a8-read-in-place` feature and the test doors,
//! the same strings are also read through the cursor's own door
//! (`cursor_walk_for_test`) and compared instruction for instruction with the
//! chunks, so the parse is the cursor's output with the flag on as with it
//! off.
#![cfg(feature = "script")]
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)] // Test assertions.

use bsv_rs::script::{Script, ScriptChunk, ScriptResource};
use bsv_rs::Error;
use std::path::{Path, PathBuf};

#[path = "../fuzz/fuzz_targets/support/chunk_walk_before_601.rs"]
mod walk_before;

use walk_before::{
    oracle_parse, oracle_truncated, OpData, OP_ENDIF, OP_IF, OP_NOTIF, OP_PUSHDATA1, OP_PUSHDATA2,
    OP_PUSHDATA4, OP_RETURN, OP_VERIF, OP_VERNOTIF,
};

fn as_op_data(chunks: &[ScriptChunk]) -> Vec<OpData> {
    chunks.iter().map(|c| (c.op, c.data.clone())).collect()
}

/// The parse of `bytes` through the public doors equals the oracle's: the
/// chunks, the truncated push, and the answer under each budget about the
/// script's own chunk-header memory.
#[track_caller]
fn check(bytes: &[u8]) {
    let unit = core::mem::size_of::<ScriptChunk>();
    let (want, none) = oracle_parse(bytes, true, usize::MAX, unit);
    assert!(none.is_none());

    let script = Script::from_binary(bytes).expect("from_binary reads any bytes");
    assert_eq!(
        as_op_data(script.chunks()),
        want,
        "chunks differ on {bytes:02x?}"
    );
    assert_eq!(
        script.truncated_push(),
        oracle_truncated(bytes),
        "the truncated push differs on {bytes:02x?}"
    );
    assert_eq!(script.to_binary(), bytes, "the bytes given");

    // The rest after a top-level OP_RETURN is read with no fold where it is
    // written as ASM; a script under more open conditionals than it can close
    // is never at depth 0, so its chunks past them are the unfolded parse.
    let (unfolded, _) = oracle_parse(bytes, false, usize::MAX, unit);
    let opened = bytes.len() + 1;
    let mut under = vec![OP_IF; opened];
    under.extend_from_slice(bytes);
    let under = Script::from_binary(&under).expect("from_binary reads any bytes");
    assert_eq!(
        as_op_data(&under.chunks()[opened..]),
        unfolded,
        "the unfolded chunks differ on {bytes:02x?}"
    );

    // Under a budget: no ceiling, nothing, one byte short of each chunk count
    // about the script's own, exactly it, and one byte past it.
    let total = want.len() * unit;
    let mut budgets = vec![0, 1, unit.saturating_sub(1), unit, unit + 1];
    budgets.extend([
        total.saturating_sub(unit),
        total.saturating_sub(1),
        total,
        total + 1,
        total / 2,
    ]);
    for budget in budgets {
        let (partial, decline) = oracle_parse(bytes, true, budget, unit);
        // A script not yet read, so the walk runs under the budget itself.
        let fresh = Script::from_binary(bytes).expect("from_binary reads any bytes");
        match (fresh.chunks_bounded(Some(budget)), decline) {
            (Ok(chunks), None) => {
                assert_eq!(
                    as_op_data(&chunks),
                    partial,
                    "budget {budget}, {bytes:02x?}"
                );
            }
            (Err(Error::ScriptResourceLimit(limit)), Some((want_limit, want_attempted))) => {
                assert!(
                    matches!(limit.resource, ScriptResource::ElementSize),
                    "budget {budget}, {bytes:02x?}: {limit:?}"
                );
                assert_eq!(
                    (limit.limit, limit.attempted, limit.work_spent),
                    (want_limit, want_attempted, None),
                    "the decline's figures differ at budget {budget} on {bytes:02x?}"
                );
                // A decline leaves nothing behind: the next read is whole.
                assert_eq!(as_op_data(fresh.chunks()), want);
            }
            (got, want) => panic!("budget {budget} on {bytes:02x?}: got {got:?}, want {want:?}"),
        }
    }
    let unbounded = Script::from_binary(bytes).expect("from_binary reads any bytes");
    assert_eq!(
        as_op_data(&unbounded.chunks_bounded(None).expect("no ceiling")),
        want
    );

    with_the_flag(bytes, &want);
}

/// Beside the unstable flag and the test doors: the cursor's own walk, read
/// through its door, is the chunk list instruction for instruction.
#[cfg(all(feature = "a8-read-in-place", feature = "internal-test-doors"))]
#[track_caller]
fn with_the_flag(bytes: &[u8], want: &[OpData]) {
    let steps = bsv_rs::script::cursor_walk_for_test(bytes);
    assert_eq!(steps.len(), want.len(), "instruction count on {bytes:02x?}");
    let truncated = oracle_truncated(bytes);
    for (index, ((op, data, cut, left), (want_op, want_data))) in steps.iter().zip(want).enumerate()
    {
        assert_eq!(op, want_op, "opcode {index} on {bytes:02x?}");
        assert_eq!(
            data.clone().map(|range| bytes[range].to_vec()),
            *want_data,
            "data {index} on {bytes:02x?}"
        );
        assert_eq!(*cut, truncated == Some(index), "cut {index}, {bytes:02x?}");
        assert_eq!(*left, want.len() - index, "left {index} on {bytes:02x?}");
    }
}

#[cfg(not(all(feature = "a8-read-in-place", feature = "internal-test-doors")))]
fn with_the_flag(_bytes: &[u8], _want: &[OpData]) {}

/// Every string value of a JSON document that is hex of whole bytes, as bytes.
fn hex_strings(value: &serde_json::Value, out: &mut Vec<Vec<u8>>) {
    match value {
        serde_json::Value::String(text) => {
            if !text.is_empty() && text.len() % 2 == 0 {
                if let Ok(bytes) = bsv_rs::primitives::from_hex(text) {
                    out.push(bytes);
                }
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|v| hex_strings(v, out)),
        serde_json::Value::Object(map) => map.values().for_each(|v| hex_strings(v, out)),
        _ => {}
    }
}

fn json_hex_strings(path: &Path) -> Vec<Vec<u8>> {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let value: serde_json::Value = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
    let mut out = Vec::new();
    hex_strings(&value, &mut out);
    out
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn the_parse_reads_the_script_vectors_as_before_601() {
    let dir = root().join("tests/vectors");
    let mut files = 0;
    let mut strings = 0;
    for entry in std::fs::read_dir(&dir).expect("tests/vectors") {
        let path = entry.expect("entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let script_file = std::path::Path::new(name)
            .extension()
            .is_some_and(|ext| ext == "json")
            && (name.starts_with("script_")
                || name.starts_with("spend_")
                || name.starts_with("sighash_scriptcode")
                || name.starts_with("pushdrop_")
                || name.starts_with("pubkey_"));
        if !script_file {
            continue;
        }
        files += 1;
        for bytes in json_hex_strings(&path) {
            check(&bytes);
            strings += 1;
        }
    }
    assert!(files >= 20, "only {files} script vector files read");
    assert!(strings >= 5_000, "only {strings} hex strings read");
}

#[test]
fn the_parse_reads_the_conformance_corpus_as_before_601() {
    let named = std::env::var("BSV_CONFORMANCE_DIR").ok();
    let dir = match &named {
        Some(dir) => PathBuf::from(dir),
        None => root().join("../ts-stack/conformance"),
    };
    let file = dir.join("vectors/sdk/scripts/evaluation.json");
    if !file.is_file() {
        assert!(
            named.is_none(),
            "BSV_CONFORMANCE_DIR names a corpus without {}",
            file.display()
        );
        eprintln!(
            "SKIP: conformance corpus not found at {} (set BSV_CONFORMANCE_DIR)",
            dir.display()
        );
        return;
    }
    let strings = json_hex_strings(&file);
    assert!(
        strings.len() >= 5_000,
        "only {} hex strings in the corpus's script domain",
        strings.len()
    );
    for bytes in &strings {
        check(bytes);
    }
}

#[test]
fn the_parse_reads_the_script_fuzz_corpora_as_before_601() {
    let targets = [
        "fuzz_script_parser",
        "fuzz_script_cursor",
        "fuzz_script_into_source_bytes",
        "fuzz_script_read_in_place",
        "fuzz_script_spend",
        "fuzz_script_spend_default",
    ];
    for target in targets {
        let dir = root().join("fuzz/corpus").join(target);
        let mut inputs = 0;
        for entry in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
            let path = entry.expect("entry").path();
            if !path.is_file() {
                continue;
            }
            let bytes = std::fs::read(&path).expect("a corpus input");
            // The input whole, and from each of its leading offsets: a target
            // reads its scripts after a few bytes of its own.
            check(&bytes);
            for skip in 1..bytes.len().min(8) {
                check(&bytes[skip..]);
            }
            inputs += 1;
        }
        assert!(inputs >= 8, "{target}: only {inputs} corpus inputs");
    }
}

#[test]
fn the_parse_reads_every_short_script_as_before_601() {
    check(&[]);
    for a in 0..=255u8 {
        check(&[a]);
        for b in 0..=255u8 {
            check(&[a, b]);
        }
    }
    // Every opcode after an open conditional, after a stray OP_ENDIF and
    // before a top-level OP_RETURN with data behind it.
    for op in 0..=255u8 {
        check(&[OP_IF, op, OP_RETURN, 0x01]);
        check(&[OP_ENDIF, op, OP_RETURN, 0x01]);
        check(&[op, 0x01, OP_RETURN, 0x4c]);
    }
}

#[test]
fn the_parse_reads_every_push_form_cut_at_every_offset_as_before_601() {
    let mut whole: Vec<Vec<u8>> = Vec::new();
    for len in [1usize, 2, 3, 74, 75] {
        let mut push = vec![len as u8];
        push.extend(std::iter::repeat_n(0xaa, len));
        whole.push(push);
    }
    for len in [0usize, 1, 75, 76, 255] {
        let mut push = vec![OP_PUSHDATA1, len as u8];
        push.extend(std::iter::repeat_n(0xbb, len));
        whole.push(push);
    }
    for len in [0usize, 1, 255, 256, 300] {
        let mut push = vec![OP_PUSHDATA2, (len & 0xff) as u8, (len >> 8) as u8];
        push.extend(std::iter::repeat_n(0xcc, len));
        whole.push(push);
    }
    for len in [0usize, 1, 256, 300] {
        let mut push = vec![OP_PUSHDATA4, (len & 0xff) as u8, (len >> 8) as u8, 0, 0];
        push.extend(std::iter::repeat_n(0xdd, len));
        whole.push(push);
    }
    // Lengths no script holds, among them one near the 32-bit index's end.
    whole.push(vec![OP_PUSHDATA2, 0xff, 0xff, 0x01]);
    whole.push(vec![OP_PUSHDATA4, 0xff, 0xff, 0xff, 0xff]);
    whole.push(vec![OP_PUSHDATA4, 0xff, 0xff, 0xff, 0xff, 0x01, 0x02]);
    whole.push(vec![OP_PUSHDATA4, 0x00, 0x00, 0x00, 0x80, 0x01]);

    let prefixes: [&[u8]; 5] = [
        &[],
        &[0x51],
        &[OP_IF],
        &[OP_ENDIF],
        &[OP_IF, OP_ENDIF, 0x01, 0x07],
    ];
    let suffixes: [&[u8]; 4] = [&[], &[0x51], &[OP_RETURN, 0x02], &[OP_ENDIF, OP_RETURN]];
    for push in &whole {
        for cut in 0..=push.len() {
            for prefix in prefixes {
                let mut bytes = prefix.to_vec();
                bytes.extend_from_slice(&push[..cut]);
                check(&bytes);
                if cut == push.len() {
                    for suffix in suffixes {
                        let mut tail = bytes.clone();
                        tail.extend_from_slice(suffix);
                        check(&tail);
                    }
                }
            }
        }
    }
}

/// A small seeded generator (xorshift64*), so the run is the same every time.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn the_parse_reads_a_generated_run_as_before_601() {
    let mut rng = Seeded(0x0601_0006_5eed_cafe);
    let structural = [
        OP_IF,
        OP_NOTIF,
        OP_VERIF,
        OP_VERNOTIF,
        OP_ENDIF,
        OP_RETURN,
        0x67,
        0xab,
        0x00,
        0x4f,
        0x51,
        0x60,
        0x76,
        0xac,
        0xff,
    ];
    for _ in 0..20_000 {
        let mut bytes = Vec::new();
        let pieces = rng.below(12);
        for _ in 0..pieces {
            match rng.below(10) {
                0..=2 => bytes.push(structural[rng.below(structural.len() as u64) as usize]),
                3 | 4 => {
                    // A direct push, whole or declaring more than follows.
                    let declared = 1 + rng.below(75) as usize;
                    let held = if rng.below(4) == 0 {
                        rng.below(declared as u64 + 1) as usize
                    } else {
                        declared
                    };
                    bytes.push(declared as u8);
                    bytes.extend((0..held).map(|_| rng.next() as u8));
                }
                5 => {
                    let declared = rng.below(256) as usize;
                    let held = rng.below(declared as u64 + 2).min(declared as u64) as usize;
                    bytes.extend([OP_PUSHDATA1, declared as u8]);
                    bytes.extend((0..held).map(|_| rng.next() as u8));
                }
                6 => {
                    let declared = rng.below(600) as usize;
                    let held = rng.below(declared as u64 + 2).min(declared as u64) as usize;
                    bytes.extend([OP_PUSHDATA2, declared as u8, (declared >> 8) as u8]);
                    bytes.extend((0..held).map(|_| rng.next() as u8));
                }
                7 => {
                    let declared = rng.below(600) as u32;
                    let top = if rng.below(8) == 0 { 0xff } else { 0 };
                    let held = rng.below(u64::from(declared) + 2).min(u64::from(declared));
                    bytes.push(OP_PUSHDATA4);
                    bytes.extend([declared as u8, (declared >> 8) as u8, 0, top]);
                    bytes.extend((0..held).map(|_| rng.next() as u8));
                }
                _ => bytes.push(rng.next() as u8),
            }
        }
        // Some scripts end inside a length prefix.
        if rng.below(6) == 0 {
            let cut = rng.below(bytes.len() as u64 + 1) as usize;
            bytes.truncate(cut);
        }
        check(&bytes);
    }
}

/// The text of `name`'s body in `source`: from its `fn` line to the next line
/// that closes a top-level item.
fn function_body<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source
        .find(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("no fn {name}"));
    let rest = &source[start..];
    let end = rest.find("\n}\n").map_or(rest.len(), |at| at + 3);
    &rest[..end]
}

#[test]
fn the_chunk_parse_and_the_truncated_push_hold_no_walk_of_their_own_601() {
    // One walk over a script's bytes: the cursor decides every instruction
    // boundary, and the chunk parse and the truncated-push index read what it
    // yields. A length prefix decoded or a conditional counted in either file
    // is a second walk.
    let read = |path: &str| std::fs::read_to_string(root().join(path)).expect(path);
    let walk_words = [
        "OP_PUSHDATA1",
        "OP_PUSHDATA2",
        "OP_PUSHDATA4",
        "OP_ENDIF",
        "OP_RETURN &&",
        "in_conditional_block",
        "push_end(",
        "push_overflows(",
    ];

    let budget = read("src/script/chunk_budget.rs");
    // The walk is `parse_walk`, one copy for each setting of the fold, which
    // `parse_chunks_within` chooses once before it (#601 step 6, remedy a).
    let parse = function_body(&budget, "parse_walk<const FOLD: bool>");
    assert!(parse.contains("next_op(bytes, pos, &mut depth)"));
    assert!(parse.contains("next_op_unfolded(bytes, pos, &mut depth)"));
    for word in walk_words {
        assert!(
            !parse.contains(word),
            "parse_walk walks the bytes itself: it names `{word}`"
        );
    }
    assert!(
        !parse.contains("bytes["),
        "parse_walk indexes the script itself"
    );

    // An instruction that carries no data is written as its opcode alone,
    // in an arm of its own: the parse builds no data vector for it.
    assert!(
        parse.contains("None => {")
            && parse.contains("chunks.push(ScriptChunk::new_opcode(op.op));"),
        "parse_walk has no arm of its own for an opcode that carries no data"
    );
    // A whole direct push's next position is the body plus the declared
    // length; the clamp is the cut push's alone, in a cold arm.
    // The pushes are read by `direct_push` and `pushdata`, each called from
    // an arm of `read_op` of its own since #1323 cut it by extraction in
    // place, and an `OP_PUSHDATA1/2/4`'s length bytes by `pushdata_length`;
    // the four are the one instruction read.
    let cursor = read("src/script/cursor.rs");
    let read_op = function_body(&cursor, "read_op");
    let direct = function_body(&cursor, "direct_push");
    let pushdata = function_body(&cursor, "pushdata");
    let length_bytes = function_body(&cursor, "pushdata_length");
    assert!(
        read_op.contains("return Some(direct_push(op, body, length));")
            && read_op.contains("return Some(pushdata(bytes, op, body, length));"),
        "read_op does not hand every push to its reader: {read_op}"
    );
    assert!(direct.contains("let end = body + declared;"));
    assert!(direct.contains("let end = cut_push_end(length, body, declared);"));
    assert!(cursor.contains("#[cold]\n#[inline]\nfn cut_push_end("));
    // The same for a whole OP_PUSHDATA1/2/4: one branch on the two
    // overflows, the next position formed by additions; the clamps are the
    // cut push's alone, in a cold arm.
    assert!(pushdata.contains("let whole = pushdata_length(bytes, op, body);"));
    assert!(pushdata.contains("let end = data_start + declared;"));
    assert!(pushdata.contains("_ => cut_pushdata(bytes, op, body),"));
    for (name, body) in [
        ("read_op", read_op),
        ("direct_push", direct),
        ("pushdata", pushdata),
        ("pushdata_length", length_bytes),
    ] {
        assert!(
            !body.contains("= push_end("),
            "{name} clamps a push in line: a walk over whole pushes waits on it"
        );
    }
    assert!(cursor.contains("#[cold]\n#[inline]\nfn cut_pushdata("));

    // `truncated_push_index` lives in `script_bytes.rs` since #1187 moved it.
    let script_bytes = read("src/script/script_bytes.rs");
    let truncated = function_body(&script_bytes, "truncated_push_index");
    assert!(truncated.contains("next_op(bytes, pos, &mut depth)"));
    assert!(script_bytes.contains("use crate::script::cursor::next_op;"));
    for word in walk_words {
        assert!(
            !truncated.contains(word),
            "truncated_push_index walks the bytes itself: it names `{word}`"
        );
    }
    assert!(!truncated.contains("bytes["));
    let script = read("src/script/script.rs");
    let parse_chunks = function_body(&script, "parse_chunks");
    assert!(parse_chunks.contains("parse_chunks_within(bytes, fold, usize::MAX)"));

    // The cursor is in every build: its declaration stands under no `cfg`.
    let module = read("src/script/mod.rs");
    let lines: Vec<&str> = module.lines().collect();
    let at = lines
        .iter()
        .position(|line| line.trim() == "pub(crate) mod cursor;")
        .expect("the cursor's declaration");
    assert!(
        !lines[at - 1].trim_start().starts_with("#["),
        "the cursor is declared under an attribute: {}",
        lines[at - 1]
    );
}

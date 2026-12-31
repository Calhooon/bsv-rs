//! The held-chunk truncated-push scan answers byte for byte as the scan over
//! the serialization, for every chunk list it reports `Found` and over a wide
//! deterministic corpus (the chunk writer and the cursor walk it mirrors).

use super::{
    serialize_chunks, truncated_push_in_held_chunks, truncated_push_index, HeldTruncation,
};
use crate::script::{Script, ScriptChunk};

/// A deterministic xorshift64 so the sweep is fixed from run to run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// The opcodes worth drawing: the two push families' boundaries, the
/// conditionals, `OP_RETURN`, and a spread of plain opcodes.
const OPS: &[u8] = &[
    0x00, 0x01, 0x02, 0x05, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x60, 0x63, 0x64, 0x65,
    0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x75, 0xac, 0xff,
];

/// The data shapes worth drawing: none, empty, and a spread of lengths that
/// straddle the direct-push and `OP_PUSHDATA1` field boundaries.
fn data_for(choice: u64) -> Option<Vec<u8>> {
    match choice {
        0 => None,
        1 => Some(Vec::new()),
        n => {
            let len = match n {
                2 => 1,
                3 => 2,
                4 => 5,
                5 => 74,
                6 => 75,
                7 => 76,
                8 => 255,
                _ => 256,
            };
            Some((0..len).map(|i| (i & 0xff) as u8).collect())
        }
    }
}

fn random_chunk(rng: &mut Rng) -> ScriptChunk {
    let op = OPS[(rng.below(OPS.len() as u64)) as usize];
    let data = data_for(rng.below(9));
    ScriptChunk { op, data }
}

/// For one list: the scan's `Found` answer equals the serialization's, and a
/// `Script` reading its held chunks answers as one reading its bytes.
fn check(chunks: &[ScriptChunk]) -> HeldClass {
    let serialized = serialize_chunks(chunks);
    let want = truncated_push_index(&serialized);
    let class = match truncated_push_in_held_chunks(chunks) {
        HeldTruncation::Complete => {
            assert_eq!(
                want, None,
                "held scan said complete but bytes truncated on {chunks:?}"
            );
            HeldClass::Found
        }
        HeldTruncation::NeedsBytes => HeldClass::NeedsBytes,
    };
    // End to end: a chunk-held script (bytes not built) and a second built
    // from the same chunks whose bytes are read give one answer.
    let held = Script::from_chunks(chunks.to_vec());
    let from_bytes = Script::from_chunks(chunks.to_vec());
    assert_eq!(
        held.truncated_push_held(),
        from_bytes.truncated_push(),
        "script doors disagreed on {chunks:?}",
    );
    assert_eq!(
        held.truncated_push_held(),
        want,
        "door vs serialized on {chunks:?}"
    );
    class
}

#[derive(PartialEq, Eq, Debug)]
enum HeldClass {
    Found,
    NeedsBytes,
}

#[test]
fn the_held_scan_equals_the_serialized_scan_over_a_deterministic_corpus() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut found = 0u64;
    let mut needs = 0u64;
    for _ in 0..20_000 {
        let n = (rng.below(5) + 1) as usize;
        let chunks: Vec<ScriptChunk> = (0..n).map(|_| random_chunk(&mut rng)).collect();
        match check(&chunks) {
            HeldClass::Found => found += 1,
            HeldClass::NeedsBytes => needs += 1,
        }
    }
    // Both arms are exercised, so neither the scan nor its fallback is vacuous.
    assert!(found > 0, "the scan never answered from the chunks");
    assert!(needs > 0, "the fallback was never taken");
}

#[test]
fn a_well_formed_large_push_is_answered_from_the_chunks() {
    // A whole direct push, a whole OP_PUSHDATA1/2/4: each serializes to one
    // aligned instruction, so the scan answers Found(None) with no fallback.
    for data_len in [0usize, 1, 75, 200, 1 << 16, (1 << 16) + 1] {
        let chunk = ScriptChunk::new_push((0..data_len).map(|i| (i & 0xff) as u8).collect());
        let chunks = vec![chunk];
        assert!(
            matches!(
                truncated_push_in_held_chunks(&chunks),
                HeldTruncation::Complete
            ),
            "a whole push of {data_len} bytes should scan from the chunks",
        );
        assert_eq!(check(&chunks), HeldClass::Found);
    }
}

#[test]
fn a_truncated_tail_push_is_named_by_both_scans() {
    // A direct push declaring more than it holds, as the last chunk: the
    // serialization ends truncated at it, and the scan falls back to the bytes
    // and names the same index.
    let chunks = vec![
        ScriptChunk::new_opcode(0x51),
        ScriptChunk {
            op: 0x05,
            data: Some(vec![1, 2, 3]),
        },
    ];
    let serialized = serialize_chunks(&chunks);
    assert_eq!(truncated_push_index(&serialized), Some(1));
    assert_eq!(check(&chunks), HeldClass::NeedsBytes);
}

#[test]
fn a_top_level_op_return_ends_the_scan_with_no_push_after_it() {
    // A top-level OP_RETURN folds the rest as data; a truncated push after it
    // is never reached, on both scans.
    let chunks = vec![
        ScriptChunk::new_opcode(0x6a),
        ScriptChunk {
            op: 0x05,
            data: Some(vec![1, 2, 3]),
        },
    ];
    assert!(matches!(
        truncated_push_in_held_chunks(&chunks),
        HeldTruncation::Complete
    ));
    assert_eq!(check(&chunks), HeldClass::Found);
}

#[test]
fn a_nested_op_return_does_not_fold_and_the_push_after_it_is_seen() {
    // OP_IF OP_RETURN <truncated push>: the OP_RETURN is below the top level,
    // so it does not fold; the truncated push after it is named by both scans.
    let chunks = vec![
        ScriptChunk::new_opcode(0x63),
        ScriptChunk::new_opcode(0x6a),
        ScriptChunk {
            op: 0x05,
            data: Some(vec![1, 2, 3]),
        },
    ];
    let serialized = serialize_chunks(&chunks);
    assert_eq!(truncated_push_index(&serialized), Some(2));
    // The nested data-less OP_RETURN is a plain opcode: the scan reads on.
    assert_eq!(check(&chunks), HeldClass::NeedsBytes);
}

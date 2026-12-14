//! #603: two crate-contract pins of `raw_tree.rs`, no reference recording
//! (an HTTP body cannot reach the copied-byte pin, `HTTPWalletJSON.ts:59`'s 256 MiB body
//! cap at two characters a byte; the second is this file's own contract).
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: tests

use super::*;

fn raw(text: &str) -> &RawValue {
    serde_json::from_str(text).unwrap()
}

// Crate contract: `src/wallet/substrates/CLAUDE.md`, rule 1, "the total
// copied bytes to 256 MiB", the reference's aggregate at
// `WalletResultValidation.ts:726-736` for a dense array, as here (`:689-692` for the historical object;
// `ts-stack@edf6e03`): the sum of the byte arrays copied is judged, a sum
// equal to the bound admitted and one past it refused.
#[test]
fn the_copied_byte_budget_is_judged_on_the_sum_crate_contract_pin_603() {
    let body = raw("[0,0]");
    let snapshot = Snapshot::read(body, "getHeight").unwrap();
    let mut at = Walk {
        copied: MAX_BYTES - 2,
        ..Walk::default()
    };
    assert_eq!(snapshot.visit(0, false, "getHeight", &mut at), Ok(()));
    assert_eq!(at.copied, MAX_BYTES);
    let mut past = Walk {
        copied: MAX_BYTES - 1,
        ..Walk::default()
    };
    assert_eq!(
        snapshot.visit(0, false, "getHeight", &mut past),
        Err(invalid(
            "getHeight",
            "byte arrays",
            &format!("at most {MAX_BYTES} total bytes")
        ))
    );
}

// Crate contract: `raw_tree.rs:294-295`, "Normalize only token spellings and
// historical bytes. Ignored values stay raw": the signable reference's token
// is re-encoded, and a token of the same length elsewhere is kept.
#[cfg(feature = "http")]
#[test]
fn only_the_reference_token_is_replaced_crate_contract_pin_603() {
    let body = raw(r#"{"signableTransaction":{"reference":"AR=="},"a":"abcd"}"#);
    let normalized = Snapshot::read(body, "createAction").unwrap().normalized();
    assert_eq!(
        normalized,
        r#"{"signableTransaction":{"reference":"AQ=="},"a":"abcd"}"#
    );
}

// Crate contract: `raw_tree.rs`'s `enqueue`, the reference's
// `normalizeBRC100WalletByteFields` (`BRC100ByteEncoding.ts:148-190` at
// `ts-stack@edf6e03`): an index-keyed object of bytes is written as an array
// under a byte field's name alone; under another name it stays the object it
// is, and under a byte field's name an object that is no byte object stays
// one too (#705; an HTTP answer cannot tell the two apart where the member is
// one the typed reading ignores).
#[cfg(feature = "http")]
#[test]
fn only_a_byte_fields_index_object_is_written_as_an_array_crate_contract_pin_705() {
    let body = raw(r#"{"other":{"0":1,"1":2},"tx":{"0":1,"1":2},"data":{"a":1}}"#);
    let normalized = Snapshot::read(body, "getHeight").unwrap().normalized();
    assert_eq!(
        normalized,
        r#"{"other":{"0":1,"1":2},"tx":[1, 2],"data":{"a":1}}"#
    );
}

// A historical byte object held compactly reads as the map form it replaces
// (#1457). Part one: a pure in-order byte object (the compact `ByteObject`
// path) and the same object reordered so its first key is not `"0"` (the map
// path, as before the compaction) normalize to the same text and read with the
// same verdict, under a byte field's name, another name and at the root. Part
// two: an independent oracle, `byte_array` off the materialized value, is the
// bytes the historical rewrite writes, whatever the length or value spelling.
#[cfg(feature = "http")]
#[test]
fn a_compact_byte_object_reads_as_the_map_form_does_1457() {
    use crate::wallet::substrates::byte_fields::byte_array;
    let norm = |text: &str| Snapshot::read(raw(text), "createAction").map(|s| s.normalized());
    // In-order form (compact path) paired with a reordered permutation of the
    // same distinct-key object (map path): a byte object, an integral-float
    // one, a negative-zero one, a gap, a non-index key, a nested array value, a
    // nested object value and an out-of-range value.
    let pairs = [
        (r#"{"0":1,"1":2,"2":3}"#, r#"{"2":3,"1":2,"0":1}"#),
        (
            r#"{"0":1.0,"1":2e0,"2":255}"#,
            r#"{"2":255,"1":2e0,"0":1.0}"#,
        ),
        (r#"{"0":-0,"1":1}"#, r#"{"1":1,"0":-0}"#),
        (r#"{"0":1,"2":2}"#, r#"{"2":2,"0":1}"#),
        (r#"{"0":1,"x":2}"#, r#"{"x":2,"0":1}"#),
        (r#"{"0":1,"1":[2,3]}"#, r#"{"1":[2,3],"0":1}"#),
        (r#"{"0":1,"1":{"0":2}}"#, r#"{"1":{"0":2},"0":1}"#),
        (r#"{"0":256,"1":2}"#, r#"{"1":2,"0":256}"#),
    ];
    for (inorder, reordered) in pairs {
        for name in ["tx", "other"] {
            let a = norm(&format!("{{\"{name}\":{inorder}}}"));
            let b = norm(&format!("{{\"{name}\":{reordered}}}"));
            assert_eq!(a, b, "{name}: {inorder} vs {reordered}");
        }
        assert_eq!(norm(inorder), norm(reordered), "root: {inorder}");
    }
    // The historical rewrite writes exactly the bytes `byte_array` reads.
    let shapes = [
        "{}",
        r#"{"0":1}"#,
        r#"{"0":0,"1":255}"#,
        r#"{"0":1,"1":2,"2":3}"#,
        r#"{"0":1.0,"1":2e0,"2":255}"#,
        r#"{"0":-0,"1":1}"#,
        r#"{"2":3,"0":1,"1":2}"#,
        r#"{"0":9,"0":1}"#,
        r#"{"0":1,"2":2}"#,
        r#"{"0":256}"#,
        "[]",
        "[1,2,3]",
        "[1.0,-0,2e0]",
    ];
    for shape in shapes {
        let value: serde_json::Value = serde_json::from_str(shape).unwrap();
        if let Some(bytes) = byte_array(&value) {
            let normalized = Snapshot::read(raw(&format!("{{\"tx\":{shape}}}")), "createAction")
                .unwrap()
                .normalized();
            let parsed: serde_json::Value = serde_json::from_str(&normalized).unwrap();
            let expected: Vec<serde_json::Value> =
                bytes.iter().map(|b| serde_json::json!(b)).collect();
            assert_eq!(parsed["tx"], serde_json::Value::Array(expected), "{shape}");
        }
    }
}

// The compact path's exact normalized text (#1457, extending #705): a byte
// field's index object becomes the array form, and under another name it stays
// the object with its values normalized to integers, whatever the spelling.
#[cfg(feature = "http")]
#[test]
fn the_compact_byte_object_normalizes_to_the_same_text_1457() {
    let norm = |text: &str| {
        Snapshot::read(raw(text), "createAction")
            .unwrap()
            .normalized()
    };
    assert_eq!(norm(r#"{"tx":{"0":1,"1":2}}"#), r#"{"tx":[1, 2]}"#);
    assert_eq!(
        norm(r#"{"other":{"0":1,"1":2}}"#),
        r#"{"other":{"0":1,"1":2}}"#
    );
    assert_eq!(norm(r#"{"tx":{"0":1.0,"1":2e0}}"#), r#"{"tx":[1, 2]}"#);
    assert_eq!(
        norm(r#"{"other":{"0":1.0,"1":2e0}}"#),
        r#"{"other":{"0":1,"1":2}}"#
    );
    assert_eq!(norm(r#"{"tx":{}}"#), r#"{"tx":{}}"#);
}

// A generated corpus pins the compact `ByteObject` path and the unrolled map
// path against `byte_array` off the materialized value, the plainest reading of
// what a byte member's bytes are, which shares no code with the snapshot reader
// (#1457, the generated twin of `a_compact_byte_object_reads_as_the_map_form_does_1457`).
// The alphabet is a few index and non-index keys over each value kind, with a
// repeat, a gap and an out-of-range value; every sequence of up to three
// entries is read under a byte-field name, so an in-order byte object takes the
// compact path and any other order the map path, and each order is judged
// against the oracle of its own text. For a distinct-key object a reorder keeps
// its content, so the compact and map readings are compared directly.
#[cfg(feature = "http")]
#[test]
fn a_generated_byte_object_reads_the_same_on_both_paths_1457() {
    use crate::wallet::substrates::byte_fields::byte_array;

    let entries: [&str; 9] = [
        r#""0":1"#,
        r#""1":2"#,
        r#""2":255"#,
        r#""1":2.0"#,
        r#""0":-0"#,
        r#""2":256"#,
        r#""x":1"#,
        r#""1":[1]"#,
        r#""0":9"#,
    ];
    let key_of = |entry: &str| -> String {
        entry
            .split(':')
            .next()
            .unwrap_or("")
            .trim_matches('"')
            .to_string()
    };
    let build = |order: &[usize]| -> String {
        let parts: Vec<&str> = order.iter().map(|&i| entries[i]).collect();
        format!("{{{}}}", parts.join(","))
    };
    let under_tx = |order: &[usize]| -> Option<serde_json::Value> {
        let body = format!(r#"{{"tx":{}}}"#, build(order));
        let text = Snapshot::read(raw(&body), "createAction")
            .ok()?
            .normalized();
        serde_json::from_str(&text).ok()
    };
    let at_root = |order: &[usize]| -> Option<serde_json::Value> {
        let text = Snapshot::read(raw(&build(order)), "createAction")
            .ok()?
            .normalized();
        serde_json::from_str(&text).ok()
    };

    // Every sequence of 0..=3 entry indices.
    let mut seqs: Vec<Vec<usize>> = vec![Vec::new()];
    let mut frontier: Vec<Vec<usize>> = vec![Vec::new()];
    for _ in 0..3 {
        let mut next = Vec::new();
        for seq in &frontier {
            for i in 0..entries.len() {
                let mut s = seq.clone();
                s.push(i);
                next.push(s);
            }
        }
        seqs.extend(next.iter().cloned());
        frontier = next;
    }

    for seq in &seqs {
        let shown = build(seq);
        // Each order read against the oracle off its own parse.
        let value: serde_json::Value = serde_json::from_str(&shown).unwrap();
        let norm = under_tx(seq).unwrap_or_else(|| panic!("read under tx: {shown}"));
        match byte_array(&value) {
            Some(bytes) => {
                let want: Vec<serde_json::Value> =
                    bytes.iter().map(|b| serde_json::json!(b)).collect();
                assert_eq!(
                    norm["tx"],
                    serde_json::Value::Array(want),
                    "oracle bytes: {shown}"
                );
            }
            None => assert!(norm["tx"].is_object(), "non-byte stayed an object: {shown}"),
        }
        // For a distinct-key object a reorder keeps its content, so the compact
        // (in order) and map (reordered) readings agree.
        let keys: Vec<String> = seq.iter().map(|&i| key_of(entries[i])).collect();
        let distinct = {
            let mut k = keys.clone();
            k.sort();
            k.dedup();
            k.len() == keys.len()
        };
        if distinct {
            let mut sorted = seq.clone();
            sorted.sort_by_key(|&i| {
                let k = key_of(entries[i]);
                (k.parse::<u64>().is_err(), k.parse::<u64>().unwrap_or(0))
            });
            assert_eq!(
                under_tx(seq),
                under_tx(&sorted),
                "tx compact vs map: {shown}"
            );
            assert_eq!(
                at_root(seq),
                at_root(&sorted),
                "root compact vs map: {shown}"
            );
        }
    }
}

// A non-historical in-order byte object is counted a node per byte in `check`
// and refused at the node bound just as the unrolled map form of the same
// bytes, so a large byte object cannot slip the graph budget (#1457, the
// mutation pass's node-count boundary). Held under a non-byte-field name, the
// object stays a `ByteObject` whose `check` adds `bytes.len()` to the node
// count.
#[test]
fn a_large_non_historical_byte_object_is_counted_a_node_per_byte_1457() {
    // `{"other":{"0":0,"1":0,..}}`; reorder swaps the first two keys so the
    // reader takes the map path instead of the compact `ByteObject` path.
    let make = |n: usize, reorder: bool| -> String {
        let mut idx: Vec<usize> = (0..n).collect();
        if reorder && n >= 2 {
            idx.swap(0, 1);
        }
        let mut text = String::with_capacity(n * 10 + 16);
        text.push_str(r#"{"other":{"#);
        for (position, i) in idx.iter().enumerate() {
            if position != 0 {
                text.push(',');
            }
            text.push('"');
            text.push_str(&i.to_string());
            text.push_str(r#"":0"#);
        }
        text.push_str("}}");
        text
    };
    // `read` runs the node check, so its verdict is the bound's.
    let verdict = |text: &str| Snapshot::read(raw(text), "getHeight").map(|_| ());
    let refused = Err(invalid("getHeight", "object graph", "a bounded result"));

    // A byte object just over the bound is refused; just under it is accepted
    // (the per-byte count, so the boundary sits at the byte count, not one node).
    assert_eq!(verdict(&make(MAX_NODES + 3, false)), refused);
    assert_eq!(verdict(&make(MAX_NODES - 3, false)), Ok(()));
    // The same bytes as an unrolled map are refused identically.
    assert_eq!(verdict(&make(MAX_NODES + 3, true)), refused);
}

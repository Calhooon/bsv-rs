//! Every `bounded_capacity` call under `src/` sizes a pre-allocation by the
//! element's minimum encoded size, never by the raw count of bytes left
//! (bsv-rs#1768).
//!
//! `bounded_capacity(count, remaining, min)` reserves room for
//! `min(count, remaining / min)` elements. Passing `min = 1` treats every
//! remaining byte as a possible element, so a collection whose element needs
//! several bytes on the wire reserves room far past what the bytes can hold. A
//! reader instead passes the element's true minimum encoded size, or, where
//! that minimum is a single byte, grows the collection from empty with
//! `Vec::new()`. Any `bounded_capacity(_, _, 1)` under `src/` is a finding,
//! save the enumerated allowlist, whose one entry reserves from a count already
//! bounded to the bytes left when it was read. The list only shrinks. Read from
//! the source, lexically (`arch_support`).
//!
//! A reader can also bypass `bounded_capacity` entirely and reserve a
//! collection straight from a declared count (`with_capacity(count)`,
//! `with_capacity_and_hasher(count, ..)`). The second rule forbids that under
//! `src/wallet/wire/`: every such call in a reader there sizes its reservation
//! through `bounded_capacity` or grows from `Vec::new()`, so a declared count
//! can never reserve room past what the bytes left can hold. The writer
//! (`writer.rs`) builds an output buffer from a caller's own size hint, not
//! from a frame's declared count, and is excluded; a `fn with_capacity`
//! definition is not a call.
//!
//! The second rule scans the wallet-wire module alone. Readers reserve a
//! collection by a declared frame count across the crate (the wallet-wire,
//! sighash, transaction, BEEF-stream, overlay-lookup and auth-payload and
//! auth-certificate readers), and every one of them outside this module
//! already routes that reservation through `bounded_capacity`, so the opening
//! rule holds its element size there. The wire module is where a reader
//! instead reserved straight from a declared count, so the second rule holds
//! this module total. Every other `with_capacity` under `src/` reserves from
//! the length of an already-parsed collection, a fixed size, a caller's own
//! element count, or an output buffer's size hint, never a declared frame
//! count.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use std::collections::BTreeSet;

/// The files allowed to pass `1` as `bounded_capacity`'s third argument, each
/// with the reason its count is already bounded before it reserves. This list
/// only shrinks.
const ALLOWED: &[&str] = &[
    // `n_inputs` is a held transaction's own input count, already bounded to
    // the bytes left at 48 bytes an input when `read_held_inputs` read it; an
    // internal deferred-buffer re-reader, not an external count, and each
    // element's own minimum encoding is one byte.
    "src/transaction/beef_stream/held_cursor.rs",
];

/// `file:line` of every `bounded_capacity(a, b, 1)` call in `source`: the
/// identifier `bounded_capacity` followed by `(` whose third top-level
/// argument is the single token `1`. The definition's third argument is
/// `min_elem_bytes: usize`, several tokens, and never matches.
fn byte_count_prealloc(source: &arch_support::Source) -> Vec<String> {
    let tokens = source.tokens();
    let mut hits = Vec::new();
    for i in 0..tokens.len() {
        if tokens[i].text != "bounded_capacity" {
            continue;
        }
        if tokens.get(i + 1).is_some_and(|t| t.text == "(") && third_argument_is_one(&tokens, i + 1)
        {
            hits.push(format!("{}:{}", source.path, tokens[i].line));
        }
    }
    hits
}

/// Whether the call whose `(` is at `open` has a third top-level argument that
/// is exactly the token `1`. A trailing comma leaves an empty final segment,
/// which is ignored.
fn third_argument_is_one(tokens: &[arch_support::Token<'_>], open: usize) -> bool {
    let end = arch_support::group_end(tokens, open); // index after the `)`
    if end <= open + 1 {
        return false;
    }
    let inner = &tokens[open + 1..end - 1];
    let mut args: Vec<&[arch_support::Token<'_>]> = Vec::new();
    let mut depth = 0usize;
    let mut from = 0usize;
    for (k, t) in inner.iter().enumerate() {
        if t.literal {
            continue;
        }
        match t.text {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            "," if depth == 0 => {
                args.push(&inner[from..k]);
                from = k + 1;
            }
            _ => {}
        }
    }
    if from < inner.len() {
        args.push(&inner[from..]);
    }
    args.get(2)
        .is_some_and(|arg| arg.len() == 1 && arg[0].text == "1")
}

#[test]
fn every_prealloc_is_bounded_by_the_element_size_not_the_byte_count_1768() {
    let sources = arch_support::sources();

    let paths: BTreeSet<&str> = sources.iter().map(|s| s.path.as_str()).collect();
    for allowed in ALLOWED {
        assert!(
            paths.contains(allowed),
            "an allowlisted file is gone; the list is stale: {allowed}"
        );
    }

    let mut findings = Vec::new();
    let mut allowed_hits = 0usize;
    for source in &sources {
        if source.path.ends_with("_tests.rs") {
            continue;
        }
        let hits = byte_count_prealloc(source);
        if ALLOWED.contains(&source.path.as_str()) {
            allowed_hits += hits.len();
        } else {
            findings.extend(hits);
        }
    }

    // The matcher works: it finds the call in the allowlisted file, so an empty
    // finding list is a real result, not an empty scan.
    assert!(
        allowed_hits > 0,
        "the scan found no `bounded_capacity(_, _, 1)` call even in the allowlist; the matcher is broken"
    );
    assert!(
        findings.is_empty(),
        "a pre-allocation is bounded by the bytes left, not the element's minimum size; pass the \
         element's minimum encoded size to `bounded_capacity`, or grow the collection from \
         `Vec::new()` where that minimum is one byte, or add the file to ALLOWED with its reason:\n{}",
        findings.join("\n")
    );
}

/// Files under this prefix read a wallet-wire frame; their collection
/// reservations must route a declared count through `bounded_capacity`.
const WIRE_READERS: &str = "src/wallet/wire/";

/// The one wire-module file that is a writer, not a reader: its `with_capacity`
/// takes a caller's own size hint for an output buffer, not a frame's declared
/// count, so it is excluded from the second rule.
const WIRE_WRITER: &str = "src/wallet/wire/writer.rs";

/// `file:line` of every `with_capacity`/`with_capacity_and_hasher` CALL in
/// `source` whose opening argument is not a `bounded_capacity(..)` call, and the
/// number of calls that are routed through it (the positive control). A `fn`
/// definition is not a call and is skipped.
fn wire_bare_count_prealloc(source: &arch_support::Source) -> (Vec<String>, usize) {
    let tokens = source.tokens();
    let mut hits = Vec::new();
    let mut routed = 0usize;
    for i in 0..tokens.len() {
        if !matches!(tokens[i].text, "with_capacity" | "with_capacity_and_hasher") {
            continue;
        }
        if i > 0 && tokens[i - 1].text == "fn" {
            continue; // a definition, not a call
        }
        if tokens.get(i + 1).is_none_or(|t| t.text != "(") {
            continue; // not a call
        }
        if first_argument_is_bounded_capacity(&tokens, i + 1) {
            routed += 1;
        } else {
            hits.push(format!("{}:{}", source.path, tokens[i].line));
        }
    }
    (hits, routed)
}

/// Whether the call whose `(` is at `open` begins its argument list with a
/// `bounded_capacity(` call.
fn first_argument_is_bounded_capacity(tokens: &[arch_support::Token<'_>], open: usize) -> bool {
    tokens
        .get(open + 1)
        .is_some_and(|t| t.text == "bounded_capacity")
        && tokens.get(open + 2).is_some_and(|t| t.text == "(")
}

#[test]
fn every_wire_reader_reservation_routes_through_the_element_size_helper_1793() {
    let sources = arch_support::sources();

    let mut findings = Vec::new();
    let mut routed = 0usize;
    for source in &sources {
        if !source.path.starts_with(WIRE_READERS)
            || source.path == WIRE_WRITER
            || source.path.ends_with("_tests.rs")
        {
            continue;
        }
        let (hits, seen) = wire_bare_count_prealloc(source);
        findings.extend(hits);
        routed += seen;
    }

    // The matcher works: it sees the calls that are routed through the helper,
    // so an empty finding list is a real result, not an empty scan.
    assert!(
        routed > 0,
        "the scan found no `with_capacity` routed through `bounded_capacity` in the wire readers; \
         the matcher is broken"
    );
    assert!(
        findings.is_empty(),
        "a wire reader reserves a collection by a bare declared count; size it through \
         `bounded_capacity(count, self.remaining(), min_elem_bytes)`, or grow it from \
         `Vec::new()` where one element's least wire size is a single byte:\n{}",
        findings.join("\n")
    );
}

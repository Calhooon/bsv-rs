//! Every pre-allocation sized from an untrusted length prefix under `src/`
//! routes through a heap-safe capacity helper, so its reservation stays within
//! both the bytes left and a fixed heap budget whatever the declared count
//! (bsv-rs#1768).
//!
//! `bounded_capacity(count, remaining, min)` returns a count bounded by
//! `min(count, remaining / min)`. The heap-safe helpers `bounded_vec`,
//! `bounded_capacity_for` and `bounded_capacity_for_map` return a count bounded
//! by that and, in addition, by a fixed byte budget divided by the element
//! size, so a `Vec::<T>::with_capacity` (or a map's `with_capacity_and_hasher`)
//! of the result reserves on the order of that budget whatever the declared
//! count. A reader sizes its reservation through one of these helpers.
//!
//! Rule A: no CALL to the count-only `bounded_capacity` exists under `src/`
//! (its one definition aside) — a reader reaches for a heap-safe helper. The
//! raw helper stays public for external callers that pass an element-sized
//! `min`, but this crate's own readers do not call it. Rule B: under
//! `src/wallet/wire/`, every `with_capacity` / `with_capacity_and_hasher` call
//! sizes its reservation through a heap-safe count helper. Rule C: no heap-safe
//! helper is called with a `min` of `1` under `src/` (the one re-reader of an
//! already-bounded internal buffer aside), so each reader passes the true least
//! wire size of one element and the bytes-left bound stays tight. Rule D: the
//! number engine under `src/primitives/number/`, whose refused reservation is a
//! `TryReserveError` its caller maps to a decline (#514), holds no run-time
//! `assert!`, `assert_eq!` or `assert_ne!`; a `debug_assert!` and a `const`
//! assertion stand. Its other panics are Clippy's to refuse (`Cargo.toml`,
//! `src/lib.rs`), which has no lint for an assertion. Read from the source,
//! lexically (`arch_support`).
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

/// The heap-safe count helpers a reservation may be sized through: each bounds
/// the count by a fixed heap budget divided by the element size as well as by
/// the bytes left.
const SAFE_COUNT_HELPERS: &[&str] = &["bounded_capacity_for", "bounded_capacity_for_map"];

/// `file:line` of every CALL to the count-only `bounded_capacity` in `source`,
/// and the number of DEFINITIONS seen (`fn bounded_capacity(`, the positive
/// control). A `use`/re-export writes `bounded_capacity,` or `bounded_capacity}`
/// — no `(` follows — and never matches. The longer identifiers
/// `bounded_capacity_for` and `bounded_capacity_for_map` are distinct tokens.
fn raw_bounded_capacity_calls(source: &arch_support::Source) -> (Vec<String>, usize) {
    let tokens = source.tokens();
    let mut hits = Vec::new();
    let mut defs = 0usize;
    for i in 0..tokens.len() {
        if tokens[i].text != "bounded_capacity" {
            continue;
        }
        if tokens.get(i + 1).is_none_or(|t| t.text != "(") {
            continue; // a use/re-export, not a call or a definition
        }
        if i > 0 && tokens[i - 1].text == "fn" {
            defs += 1; // the definition, not a call
        } else {
            hits.push(format!("{}:{}", source.path, tokens[i].line));
        }
    }
    (hits, defs)
}

#[test]
fn every_reader_prealloc_routes_through_a_heap_safe_helper_1768() {
    let sources = arch_support::sources();

    let mut findings = Vec::new();
    let mut defs = 0usize;
    for source in &sources {
        if source.path.ends_with("_tests.rs") {
            continue;
        }
        let (hits, d) = raw_bounded_capacity_calls(source);
        findings.extend(hits);
        defs += d;
    }

    // The matcher works: it finds the `fn bounded_capacity(` definition, so an
    // empty finding list is a real result, not an empty scan.
    assert!(
        defs > 0,
        "the scan found no `fn bounded_capacity(` definition; the matcher is broken"
    );
    assert!(
        findings.is_empty(),
        "a reader calls the count-only `bounded_capacity`; route its reservation through \
         `bounded_vec`, `bounded_capacity_for` or `bounded_capacity_for_map`:\n{}",
        findings.join("\n")
    );
}

/// Files under this prefix read a wallet-wire frame; their collection
/// reservations must route a declared count through a heap-safe helper.
const WIRE_READERS: &str = "src/wallet/wire/";

/// The one wire-module file that is a writer, not a reader: its `with_capacity`
/// takes a caller's own size hint for an output buffer, not a frame's declared
/// count, so it is excluded from the second rule.
const WIRE_WRITER: &str = "src/wallet/wire/writer.rs";

/// `file:line` of every `with_capacity`/`with_capacity_and_hasher` CALL in
/// `source` whose opening argument is not a heap-safe count helper, and the
/// number of calls that are routed through one (the positive control). A `fn`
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
        if first_argument_is_safe_helper(&tokens, i + 1) {
            routed += 1;
        } else {
            hits.push(format!("{}:{}", source.path, tokens[i].line));
        }
    }
    (hits, routed)
}

/// Whether the call whose `(` is at `open` begins its argument list with a
/// heap-safe count helper (a bare call `name(` or a turbofished `name::<`).
fn first_argument_is_safe_helper(tokens: &[arch_support::Token<'_>], open: usize) -> bool {
    tokens
        .get(open + 1)
        .is_some_and(|t| SAFE_COUNT_HELPERS.contains(&t.text))
        && tokens
            .get(open + 2)
            .is_some_and(|t| matches!(t.text, "(" | "::"))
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

    // The matcher works: it sees the calls routed through a heap-safe helper,
    // so an empty finding list is a real result, not an empty scan.
    assert!(
        routed > 0,
        "the scan found no `with_capacity` routed through a heap-safe count helper in the wire \
         readers; the matcher is broken"
    );
    assert!(
        findings.is_empty(),
        "a wire reader reserves a collection by a bare declared count; size it through \
         `bounded_capacity_for`/`bounded_capacity_for_map(count, self.remaining(), min)`, or grow \
         it from `Vec::new()`/`bounded_vec` where one element's least wire size is a single \
         byte:\n{}",
        findings.join("\n")
    );
}

/// The heap-safe helpers whose `min_elem_bytes` argument must be the true least
/// wire size of one element, never `1`: a `min` of `1` treats every remaining
/// byte as a possible element, the loosest bytes-left bound. (Rule A already
/// bars the count-only `bounded_capacity`.)
const MIN_BOUNDED_HELPERS: &[&str] = &[
    "bounded_vec",
    "bounded_capacity_for",
    "bounded_capacity_for_map",
];

/// The one file whose heap-safe call passes `min = 1` by design, with the
/// reason its count is already bounded before it reserves. This list only
/// shrinks.
const MIN_ONE_ALLOWED: &[&str] = &[
    // `n_inputs` is a held transaction's own input count, already bounded to
    // the bytes left when `read_held_inputs` read it; an internal deferred-
    // buffer re-reader, not an external count, and each unlocking script's own
    // least wire size is a single byte.
    "src/transaction/beef_stream/held_cursor.rs",
];

/// The index of the `(` that opens the argument list of the call whose helper
/// name is at `name`, past an optional `::<...>` turbofish; `None` when no call
/// follows (a `use`/re-export, or the `<T>` of a `fn` definition).
fn helper_call_open(tokens: &[arch_support::Token<'_>], name: usize) -> Option<usize> {
    let mut j = name + 1;
    if tokens.get(j).is_some_and(|t| t.text == "::") {
        j += 1;
        if tokens.get(j).is_none_or(|t| t.text != "<") {
            return None;
        }
        let mut depth = 0usize;
        while let Some(t) = tokens.get(j) {
            match t.text {
                "<" => depth += 1,
                ">" => {
                    depth -= 1;
                    if depth == 0 {
                        j += 1;
                        break;
                    }
                }
                _ => {}
            }
            j += 1;
        }
    }
    tokens.get(j).filter(|t| t.text == "(").map(|_| j)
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

/// `file:line` of every heap-safe helper CALL in `source` whose third argument
/// is the single token `1`.
fn helper_min_one_calls(source: &arch_support::Source) -> Vec<String> {
    let tokens = source.tokens();
    let mut hits = Vec::new();
    for i in 0..tokens.len() {
        if !MIN_BOUNDED_HELPERS.contains(&tokens[i].text) {
            continue;
        }
        if i > 0 && tokens[i - 1].text == "fn" {
            continue; // a definition, not a call
        }
        if let Some(open) = helper_call_open(&tokens, i) {
            if third_argument_is_one(&tokens, open) {
                hits.push(format!("{}:{}", source.path, tokens[i].line));
            }
        }
    }
    hits
}

#[test]
fn no_reader_treats_every_remaining_byte_as_one_element_1768() {
    let sources = arch_support::sources();

    let mut findings = Vec::new();
    let mut control = 0usize;
    for source in &sources {
        if source.path.ends_with("_tests.rs") {
            continue;
        }
        let hits = helper_min_one_calls(source);
        control += hits.len();
        if MIN_ONE_ALLOWED.contains(&source.path.as_str()) {
            continue;
        }
        findings.extend(hits);
    }

    // The matcher works: it finds the one allowlisted `min = 1` call, so an
    // empty finding list is a real result, not an empty scan.
    assert!(
        control > 0,
        "the scan found no heap-safe helper call with `min = 1`, not even the allowlisted one; \
         the matcher is broken"
    );
    assert!(
        findings.is_empty(),
        "a reader sizes a heap-safe pre-allocation with `min = 1`, treating every remaining byte \
         as a possible element; pass the true least wire size of one element:\n{}",
        findings.join("\n")
    );
}

/// The lines of `tokens` that assert at run time: `assert!` (one that opens
/// a constant's value, `const _: () = assert!(..)`, is the compiler's),
/// `assert_eq!` and `assert_ne!`.
fn run_time_asserts(tokens: &[arch_support::Token<'_>]) -> Vec<usize> {
    (0..tokens.len())
        .filter(|&at| {
            !tokens[at].literal
                && matches!(tokens[at].text, "assert" | "assert_eq" | "assert_ne")
                && tokens.get(at + 1).is_some_and(|t| t.text == "!")
                && !(tokens[at].text == "assert" && at > 0 && tokens[at - 1].text == "=")
        })
        .map(|at| tokens[at].line)
        .collect()
}

#[test]
fn the_number_engine_asserts_nothing_at_run_time_514() {
    let mut read = 0;
    let mut errors = Vec::new();
    for source in arch_support::sources() {
        if !source.path.starts_with("src/primitives/number/") || source.path.ends_with("_tests.rs")
        {
            continue;
        }
        read += 1;
        for line in run_time_asserts(&source.tokens()) {
            errors.push(format!("{}:{line}", source.path));
        }
    }
    // the module, the engine and its four parts at least
    assert!(read >= 6, "{read} engine files read");
    assert!(
        errors.is_empty(),
        "a run-time assertion in the number engine, an abort on wasm32:\n{}",
        errors.join("\n")
    );

    let planted =
        "fn f(x: u8) {\n    assert!(x > 0);\n    assert_eq!(x, 1);\n    assert_ne!(x, 2);\n}\n";
    let tokens = arch_support::code_tokens(planted, false);
    assert_eq!(run_time_asserts(&tokens), [2, 3, 4]);
    let spared = "const _: () = assert!(1 == 1);\nfn g(x: u8) {\n    debug_assert!(x > 0);\n    // assert!(false)\n    let _ = \"assert!()\";\n}\n";
    let tokens = arch_support::code_tokens(spared, false);
    assert!(run_time_asserts(&tokens).is_empty());
}

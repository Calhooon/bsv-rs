//! Inside the crate, matches on crate-owned `#[non_exhaustive]` enums stay
//! exhaustive rather than adding a catch-all arm for the attribute's sake. Any
//! production `match` under `src/` whose patterns name a variant of a
//! `#[non_exhaustive]` pub enum (by its name, or by `Self` inside the enum's own
//! `impl`) and hold a top-level arm that catches every value (`_`, a binding
//! such as `other`, `other @ _`, or a `|` alternative that is one; a guarded
//! arm catches no more than its guard lets through) must appear in [`ALLOWED`]
//! with its reason; stale or mismatched entries fail. An arm ends at its
//! top-level `,` or at the `}` of a block-like body written without one.
//!
//! A pattern names the enum by its path, so the scan refuses the ways a file
//! reaches the enum under another name: a `use` of its variants, a `use` that
//! renames it, a free `type` alias ([`ALIASES_ALLOWED`] holds the one there
//! is). What the scan cannot see, being lexical: a `match` none of whose arms
//! names a variant (every arm a guarded binding, or `_`), a value matched
//! through a macro's expansion, and a catch-all nested inside another pattern
//! (`Err(e)` beside `Err(Error::X(..))`, `Some(_)`, `(_, _)`): the scan does
//! not know a nested binding's type, so such an arm is read by a person.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::{group_end, impl_blocks, self_type_at, type_named, Source, Token};
use std::collections::{BTreeMap, BTreeSet};

/// Existing catch-all matches over crate-owned `#[non_exhaustive]` enums under
/// `src/`, each `(file, enum name, count, reason)`: a dispatch or a filter
/// that passes every other value through unchanged, an accessor that answers
/// `None` for the other variants, or a fail-closed refusal at a door.
const ALLOWED: &[(&str, &str, usize, &str)] = &[
    (
        "src/auth/certificates/bounds.rs",
        "Error",
        1,
        "maps three errors to the reference's words and prints every other error as it is",
    ),
    (
        "src/auth/certificates/certificate_binary.rs",
        "Error",
        1,
        "moves an AuthError to the certificate class and passes every other reader fault through",
    ),
    (
        "src/auth/peer_incoming.rs",
        "MessageType",
        3,
        "maps the two certificate message types separately and labels/routes the remaining message types",
    ),
    (
        "src/auth/transports/socketio/mod.rs",
        "EngineIoPacket",
        2,
        "the default `send_engineio` sends a Message frame and refuses every other packet by its name; the listener handles Ping and Message and ignores the remaining Engine.IO control frames",
    ),
    (
        "src/auth/types.rs",
        "MessageType",
        1,
        "validates certificate-bearing message types and treats remaining types as non-certificate",
    ),
    (
        "src/auth/utils/nonce.rs",
        "Error",
        1,
        "unwraps WalletRefusal variants and preserves all other wallet errors",
    ),
    (
        "src/auth/utils/nonce.rs",
        "WalletRefusalClass",
        1,
        "matches WalletRefusalClass::InvalidHmac inside Error::WalletRefusal and returns false otherwise",
    ),
    (
        "src/compat/bip39/mnemonic.rs",
        "Language",
        1,
        "Japanese alone takes the ideographic space; every other wordlist a plain space",
    ),
    (
        "src/error.rs",
        "Error",
        1,
        "reads the transport fault two variants carry; None for every other error",
    ),
    (
        "src/error/wallet_refusal.rs",
        "WalletRefusalClass",
        2,
        "the wire code and the code name of the SDK's classes; None for the toolbox's other classes",
    ),
    (
        "src/identity/client_lookup.rs",
        "LookupAnswer",
        1,
        "accepts OutputList and refuses every other LookupAnswer variant at the lookup door",
    ),
    (
        "src/identity/revoke.rs",
        "LookupAnswer",
        1,
        "accepts non-empty OutputList and refuses every other LookupAnswer variant at the revoke door",
    ),
    (
        "src/kvstore/local_lookup.rs",
        "Error",
        1,
        "forwards declines and wraps remaining lookup errors",
    ),
    (
        "src/kvstore/local_parser_words.rs",
        "Error",
        1,
        "rewords the two key-text errors and passes every other error through",
    ),
    (
        "src/overlay/canonical_pushdrop.rs",
        "Error",
        1,
        "rewords wallet errors and passes every other error through",
    ),
    (
        "src/overlay/topic_broadcaster/discovery.rs",
        "LookupAnswer",
        1,
        "accepts bounded OutputList and refuses every other LookupAnswer variant at the SHIP door",
    ),
    (
        "src/registry/client.rs",
        "LookupAnswer",
        1,
        "extracts OutputList from lookup answers and returns an empty list for other answer kinds",
    ),
    (
        "src/registry/definition_checks.rs",
        "DefinitionType",
        1,
        "matches (DefinitionType, slice) arity pairs and returns false when slice length disagrees",
    ),
    (
        "src/registry/token.rs",
        "Error",
        1,
        "rewords a wallet refusal and passes every other error through",
    ),
    (
        "src/registry/types.rs",
        "DefinitionData",
        3,
        "the three `as_*` accessors: one variant's data, None for the others",
    ),
    (
        "src/transaction/beef_stream/budget.rs",
        "NotJudgedCause",
        1,
        "extracts total work only from TransactionWorkBudgetExceeded and returns None for other causes",
    ),
    (
        "src/transaction/beef_stream/budget.rs",
        "Verdict",
        1,
        "the work of a budget refusal; None for every other verdict",
    ),
    (
        "src/transaction/broadcasters/transport_fault.rs",
        "TransportFault",
        1,
        "includes retry_after_ms for RateLimited and status alone for other transport faults",
    ),
    (
        "src/transaction/chain_tracker.rs",
        "ChainTrackerError",
        2,
        "reads the transport fault (None otherwise) and converts it whole, every other error carried by its text",
    ),
    (
        "src/transaction/spending.rs",
        "InputRefusal",
        2,
        "the resource limit of a declined input (None otherwise), and `PartialEq`'s pairs of unlike variants",
    ),
    (
        "src/transaction/verify_refusal.rs",
        "ScriptResource",
        1,
        "maps ScriptResource::Work with work_spent to WorkBudgetExceeded and returns None otherwise",
    ),
    (
        "src/wallet/wire/processor.rs",
        "Error",
        2,
        "maps coded wallet refusals to wire error codes and replaces remaining errors with generic text",
    ),
    (
        "src/wallet/wire/processor/handlers.rs",
        "WalletCall",
        3,
        "dispatches disjoint WalletCall groups across helper functions with unreachable fallback",
    ),
    (
        "src/wallet/wire/reader.rs",
        "Error",
        1,
        "rewords an underflow and passes every other reader error through",
    ),
    (
        "src/wallet/wire/results.rs",
        "Error",
        1,
        "takes an accepted on-chain abort as a result and passes every other answer through",
    ),
    (
        "src/wallet/wire/validation.rs",
        "Error",
        2,
        "extracts wire codes from coded wallet error variants (None for the rest) and the words of wallet errors (every other error's own text)",
    ),
];

/// The places a crate enum is reached under another name ([`aliases`]), each
/// `(file, enum name, reason)`.
const ALIASES_ALLOWED: &[(&str, &str, &str)] = &[(
    "src/lib.rs",
    "Algorithm",
    "the crate root's public re-export of `totp::Algorithm` as `TotpAlgorithm`; no `match` reads it",
)];

/// Collects every `#[non_exhaustive] pub enum Name` declared under `src/`.
fn non_exhaustive_enums(sources: &[Source]) -> BTreeMap<String, BTreeSet<String>> {
    let mut enums: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for source in sources {
        if source.path.ends_with("_tests.rs") || source.path.ends_with("/tests.rs") {
            continue;
        }
        let tokens = source.tokens_with_attributes();
        let mut i = 0;
        let mut saw_non_exhaustive = false;
        while i < tokens.len() {
            if tokens[i].text == "#" && tokens.get(i + 1).is_some_and(|t| t.text == "[") {
                let end = group_end(&tokens, i + 1);
                if tokens[i + 2..end]
                    .iter()
                    .any(|t| !t.literal && t.text == "non_exhaustive")
                {
                    saw_non_exhaustive = true;
                }
                i = end;
                continue;
            }
            if tokens[i].text == "pub"
                && tokens.get(i + 1).is_some_and(|t| t.text == "enum")
                && tokens.get(i + 2).is_some_and(|t| !t.literal)
            {
                let name = tokens[i + 2].text.to_owned();
                if saw_non_exhaustive {
                    enums.entry(name).or_default().insert(source.path.clone());
                }
                saw_non_exhaustive = false;
                i += 3;
                continue;
            }
            if matches!(tokens[i].text, ";" | "{" | "}") {
                saw_non_exhaustive = false;
            }
            i += 1;
        }
    }
    enums
}

/// Whether an arm's pattern (its guard already cut off) catches every value: `_`, a binding
/// (`other`, `ref other`, `mut other`, `other @ _`), or a top-level `|` alternative that is one.
fn catches_all(pat: &[Token<'_>]) -> bool {
    let mut depth = 0usize;
    let mut from = 0;
    let mut alternatives = Vec::new();
    for (k, t) in pat.iter().enumerate() {
        match t.text {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            "|" if depth == 0 => {
                alternatives.push(&pat[from..k]);
                from = k + 1;
            }
            _ => {}
        }
    }
    alternatives.push(&pat[from..]);
    alternatives.iter().any(|alt| {
        let texts: Vec<&str> = alt.iter().map(|t| t.text).collect();
        let texts = match texts.as_slice() {
            ["ref", "mut", rest @ ..] | ["ref" | "mut", rest @ ..] => rest.to_vec(),
            all => all.to_vec(),
        };
        let binding = |name: &str| {
            name.starts_with(|c: char| c.is_lowercase() || c == '_')
                && name.chars().all(|c| c.is_alphanumeric() || c == '_')
                && !matches!(name, "true" | "false")
        };
        let literal = alt.iter().any(|t| t.literal);
        !literal
            && match texts.as_slice() {
                [name] => binding(name),
                [name, "@", "_"] => binding(name),
                _ => false,
            }
    })
}

/// Returns `(enum_name, match_line)` for each `match` in `tokens` whose arm
/// patterns name a `#[non_exhaustive]` enum (by its name, or by `Self` inside its own `impl`)
/// and include a top-level arm that catches every value ([`catches_all`]): `_`, or a binding.
/// An arm's end is its top-level `,`, or the `}` that closes a block-like body written without
/// one. Skips files declaring a private enum with the same short name (e.g. `raw_tree.rs`'s
/// `Kind`).
fn wildcard_matches(
    source: &Source,
    enums: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<(String, usize)> {
    let tokens = source.tokens();
    let blocks = impl_blocks(&tokens);
    // Local private enums in this file whose name collides with a pub enum elsewhere.
    let mut private_enums = BTreeSet::new();
    for i in 0..tokens.len() {
        if tokens[i].text == "enum"
            && tokens.get(i + 1).is_some_and(|t| !t.literal)
            && (i == 0 || tokens[i - 1].text != "pub")
        {
            private_enums.insert(tokens[i + 1].text);
        }
    }

    let mut hits = Vec::new();
    for i in 0..tokens.len() {
        if tokens[i].literal || tokens[i].text != "match" {
            continue;
        }
        // Locate opening `{` of the match body at top paren/bracket depth.
        let mut j = i + 1;
        let mut paren_depth = 0usize;
        while j < tokens.len() {
            match tokens[j].text {
                "(" | "[" => paren_depth += 1,
                ")" | "]" => paren_depth = paren_depth.saturating_sub(1),
                "{" if paren_depth == 0 => break,
                ";" if paren_depth == 0 => {
                    j = tokens.len();
                    break;
                }
                _ => {}
            }
            j += 1;
        }
        if j >= tokens.len() || tokens[j].text != "{" {
            continue;
        }
        let close = group_end(&tokens, j);
        let (start, end) = (j + 1, close.saturating_sub(1));

        // Walk top-level match arms: pattern tokens up to `=>`, then skip arm expression.
        let mut k = start;
        let mut matched_enums: BTreeSet<String> = BTreeSet::new();
        let mut has_wildcard = false;
        while k < end {
            // Collect pattern up to top-level `=>`.
            while k < end && tokens[k].text == "," {
                k += 1;
            }
            let pat_start = k;
            let mut depth = 0usize;
            let mut guard = None;
            while k < end {
                match tokens[k].text {
                    "{" | "(" | "[" => depth += 1,
                    "}" | ")" | "]" => depth = depth.saturating_sub(1),
                    "if" if depth == 0 && guard.is_none() => guard = Some(k),
                    "=" if depth == 0 && tokens.get(k + 1).is_some_and(|t| t.text == ">") => break,
                    _ => {}
                }
                k += 1;
            }
            if k >= end {
                break;
            }
            let pat = &tokens[pat_start..guard.unwrap_or(k)];
            if guard.is_none() && catches_all(pat) {
                has_wildcard = true;
            }
            for at in pat_start..guard.unwrap_or(k) {
                let name = type_named(&tokens, &blocks, at);
                if !tokens[at].literal
                    && tokens.get(at + 1).is_some_and(|t| t.text == "::")
                    && enums.contains_key(name)
                    && !private_enums.contains(name)
                {
                    matched_enums.insert(name.to_owned());
                }
            }
            // Skip `=` `>` and the arm's body: to its top-level `,`, or to the `}` that ends a
            // block-like body (`{ .. }`, `if .. else ..`, `match`, a loop, `unsafe { .. }`)
            // written without a comma.
            k += 2;
            let block_like = tokens.get(k).is_some_and(|t| {
                matches!(
                    t.text,
                    "{" | "if" | "match" | "loop" | "while" | "for" | "unsafe" | "async"
                )
            });
            let mut body_depth = 0usize;
            while k < end {
                match tokens[k].text {
                    "{" | "(" | "[" => body_depth += 1,
                    "}" | ")" | "]" => {
                        body_depth = body_depth.saturating_sub(1);
                        let next = tokens.get(k + 1).map(|t| t.text);
                        if body_depth == 0
                            && block_like
                            && tokens[k].text == "}"
                            && !matches!(next, Some("else" | "." | "?" | "as"))
                        {
                            k += 1;
                            break;
                        }
                    }
                    "," if body_depth == 0 => {
                        k += 1;
                        break;
                    }
                    _ => {}
                }
                k += 1;
            }
        }
        if has_wildcard {
            for name in matched_enums {
                hits.push((name, tokens[i].line));
            }
        }
    }
    hits
}

/// The names a path that starts inside this crate opens with: `crate`, `self`, `super` and the
/// crate root's modules.
fn crate_rooted(first: &str) -> bool {
    matches!(first, "crate" | "self" | "super")
        || std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join(first)
            .is_dir()
        || std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join(format!("{first}.rs"))
            .is_file()
}

/// Each place a file reaches one of the crate's `#[non_exhaustive]` enums under another name,
/// where an arm's pattern would no longer name it: a `use` of its variants (`use
/// crate::Enum::*`, `use crate::Enum::{A, B}`), a `use` that renames it (`use crate::Enum as
/// E`; `as _` names nothing), or a free `type` alias of it. A path is the crate's where it
/// starts at `crate`, `self`, `super` or one of the crate root's modules (a `use` of a
/// dependency's `Error` is another type); a `type` inside an `impl` is a trait's associated type.
fn aliases(source: &Source, enums: &BTreeMap<String, BTreeSet<String>>) -> Vec<(String, usize)> {
    let tokens = source.tokens();
    let blocks = impl_blocks(&tokens);
    let mut found = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let t = tokens[i];
        if t.literal || !matches!(t.text, "use" | "type") {
            i += 1;
            continue;
        }
        let end = (i..tokens.len())
            .find(|&k| tokens[k].text == ";")
            .unwrap_or(tokens.len());
        let statement = &tokens[i + 1..end];
        let rooted = |from: usize| {
            statement
                .get(from..)
                .and_then(|rest| rest.iter().find(|t| !matches!(t.text, "::" | "{")))
                .is_some_and(|first| crate_rooted(first.text))
        };
        for k in 0..statement.len() {
            let name = statement[k].text;
            if statement[k].literal || !enums.contains_key(name) {
                continue;
            }
            let next = statement.get(k + 1).map(|n| n.text);
            let reached = if t.text == "use" {
                rooted(0)
                    && (next == Some("::")
                        || (next == Some("as")
                            && statement.get(k + 2).is_some_and(|n| n.text != "_")))
            } else {
                let eq = statement.iter().position(|n| n.text == "=");
                self_type_at(&blocks, i).is_none()
                    && eq.is_some_and(|eq| k > eq && k + 1 == statement.len())
                    && eq.is_some_and(|eq| k == eq + 1 || rooted(eq + 1))
            };
            if reached {
                found.push((name.to_owned(), t.line));
            }
        }
        i = end;
    }
    found
}

fn check_sources(sources: &[Source]) -> Vec<String> {
    let enums = non_exhaustive_enums(sources);
    let mut refusals = Vec::new();
    let mut aliased: BTreeSet<(String, String)> = BTreeSet::new();
    let mut counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut lines: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for source in sources {
        if source.path.ends_with("_tests.rs") || source.path.ends_with("/tests.rs") {
            continue;
        }
        for (name, line) in aliases(source, &enums) {
            if ALIASES_ALLOWED
                .iter()
                .any(|(path, enum_name, _)| *path == source.path && *enum_name == name)
            {
                aliased.insert((source.path.clone(), name));
            } else {
                refusals.push(format!(
                    "{}:{line}: reaches #[non_exhaustive] enum `{name}` under another name (a \
                     `use` of its variants, a rename, or a `type` alias); an arm's pattern names \
                     the enum by its path",
                    source.path
                ));
            }
        }
        for (enum_name, line) in wildcard_matches(source, &enums) {
            let key = (source.path.clone(), enum_name);
            lines.entry(key.clone()).or_default().push(line);
            *counts.entry(key).or_default() += 1;
        }
    }

    for ((path, enum_name), count) in &counts {
        let at = &lines[&(path.clone(), enum_name.clone())];
        match ALLOWED
            .iter()
            .find(|(p, e, _, _)| p == path && e == enum_name)
        {
            None => refusals.push(format!(
                "{path}: adds {count} internal wildcard `_ =>` match(es) on #[non_exhaustive] \
                 enum `{enum_name}` (lines {at:?}); match exhaustively inside the crate"
            )),
            Some((_, _, expected, _)) if count != expected => refusals.push(format!(
                "{path}: has {count} internal wildcard `_ =>` match(es) on `{enum_name}` \
                 (lines {at:?}), expected {expected}"
            )),
            Some(_) => {}
        }
    }
    for (path, enum_name, _) in ALIASES_ALLOWED {
        if !aliased.contains(&((*path).to_owned(), (*enum_name).to_owned())) {
            refusals.push(format!(
                "stale ALIASES_ALLOWED entry ({path}, {enum_name}): the name is no longer reached; \
                 remove the entry"
            ));
        }
    }
    for (path, enum_name, expected, reason) in ALLOWED {
        if reason.trim().is_empty() {
            refusals.push(format!(
                "ALLOWED entry ({path}, {enum_name}) carries no reason"
            ));
        }
        if !counts.contains_key(&((*path).to_owned(), (*enum_name).to_owned())) {
            refusals.push(format!(
                "stale ALLOWED entry ({path}, {enum_name}, {expected}): no matching wildcard arm \
                 remains; remove the entry"
            ));
        }
    }
    refusals
}

#[test]
fn internal_matches_on_non_exhaustive_enums_stay_exhaustive() {
    let sources = arch_support::sources();
    let enums = non_exhaustive_enums(&sources);
    assert!(
        enums.contains_key("RPuzzleType") && enums.contains_key("ScriptResource"),
        "scanner must discover crate #[non_exhaustive] enums"
    );
    let refusals = check_sources(&sources);
    assert!(refusals.is_empty(), "{}", refusals.join("\n"));

    // Planted: each a catch-all over one of the crate's own open enums, refused by its file.
    let plants = [
        (
            "a `_` arm",
            "fn f(t: RPuzzleType) -> u8 { match t { RPuzzleType::Raw => 0, _ => 1 } }",
        ),
        (
            "a binding arm",
            "fn f(t: RPuzzleType) -> u8 { match t { RPuzzleType::Raw => 0, other => 1 } }",
        ),
        (
            "an underscored binding arm",
            "fn f(t: RPuzzleType) -> u8 { match t { RPuzzleType::Raw => 0, _other => 1 } }",
        ),
        (
            "a bound `_` arm",
            "fn f(t: RPuzzleType) -> u8 { match t { RPuzzleType::Raw => 0, o @ _ => 1 } }",
        ),
        (
            "`Self::` inside the enum's own impl",
            "impl RPuzzleType { fn f(&self) -> u8 { match self { Self::Raw => 0, _ => 1 } } }",
        ),
        (
            "after an arm with no comma",
            "fn f(t: RPuzzleType, c: bool) -> u8 { match t { RPuzzleType::Raw => if c { 0 } \
             else { 2 } _ => 1 } }",
        ),
        (
            "after a block arm with no comma",
            "fn f(t: RPuzzleType) -> u8 { match t { RPuzzleType::Raw => { 0 } _ => 1 } }",
        ),
        (
            "the variants imported",
            "use crate::script::templates::RPuzzleType::*;\nfn f(t: RPuzzleType) -> u8 { match t \
             { Raw => 0, _ => 1 } }",
        ),
        (
            "the enum renamed",
            "use crate::script::templates::RPuzzleType as K;\nfn f(t: K) -> u8 { match t { \
             K::Raw => 0, _ => 1 } }",
        ),
        (
            "a type alias",
            "type K = crate::script::templates::RPuzzleType;\nfn f(t: K) -> u8 { match t { \
             K::Raw => 0, _ => 1 } }",
        ),
    ];
    let mut passed = Vec::new();
    let mut planted = sources;
    for (what, text) in plants {
        planted.push(Source {
            path: "src/script/planted_wildcard.rs".to_owned(),
            text: text.to_owned(),
        });
        let planted_refusals = check_sources(&planted);
        planted.pop();
        if !(planted_refusals.len() == 1
            && planted_refusals[0].contains("src/script/planted_wildcard.rs"))
        {
            passed.push((what, planted_refusals));
        }
    }
    assert!(
        passed.is_empty(),
        "plants the check did not refuse: {passed:?}"
    );
}

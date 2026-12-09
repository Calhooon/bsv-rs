//! Refuse new text classification in the transport directories (#87), the
//! overlay facilitators, the storage doors, AuthFetch's fallback and the live
//! fee policy among them since #98.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::rules;

const HOMES: &[&str] = &[
    "src/wallet/substrates/",
    "src/auth/transports/",
    "src/transaction/broadcasters/",
    "src/transaction/chain_trackers/",
    // #98: the overlay facilitators answer the one class too
    "src/overlay/facilitators",
    // #98: and the storage doors, their exchange, AuthFetch's fallback and
    // the live fee policy
    "src/storage/",
    "src/util/idle_gap.rs",
    "src/auth/clients/fallback.rs",
    "src/transaction/fee_models/live_policy.rs",
];

// Conservatively scan all literal comparisons: error variable names and
// aliases are not reliable. Today's protocol comparisons are allowed as whole
// lines, never as permission for an entire file. #87 reviewed this list
// (docs/ARCH-RULES.md section 3): every line a protocol comparison, no
// error-message allowance.
const ALLOWED: &[(&str, &str, usize)] = &[
    // #432: the result decoder's ECMAScript array-index key order.
    (
        "src/wallet/substrates/result_values.rs",
        ".filter(|n| *n != u32::MAX && n.to_string() == key);",
        1,
    ),
    // #432: method dispatch, schema-field names, filter modes and canonical
    // JSON index spellings. These predicates never inspect error messages.
    (
        "src/wallet/substrates/result_values/actions.rs",
        "if call == \"createAction\" {",
        1,
    ),
    (
        "src/wallet/substrates/result_values/actions.rs",
        "if call == \"signAction\" {",
        1,
    ),
    (
        "src/wallet/substrates/result_values/actions.rs",
        "if call == \"signAction\" && result.contains_key(\"noSendChange\") {",
        1,
    ),
    (
        "src/wallet/substrates/result_values/boundary.rs",
        "if call == \"createAction\" {",
        1,
    ),
    (
        "src/wallet/substrates/result_values/raw_tree.rs",
        "key == &i.to_string() && matches!(value, Member::Scalar(text) if is_byte(text))",
        1,
    ),
    (
        "src/wallet/substrates/result_values/certificates.rs",
        "if call == \"listCertificates\" {",
        1,
    ),
    (
        "src/wallet/substrates/result_values/certificates.rs",
        "if key == \"certifier\" {",
        1,
    ),
    (
        "src/wallet/substrates/result_values/certificates.rs",
        "if call == \"discoverByIdentityKey\"",
        1,
    ),
    (
        "src/wallet/substrates/result_values/certificates.rs",
        "if call == \"discoverByAttributes\" {",
        1,
    ),
    (
        "src/wallet/substrates/result_values/identity.rs",
        "Some(actual) if key == \"userName\" => *actual == normalized,",
        1,
    ),
    (
        "src/wallet/substrates/result_values/lists.rs",
        "if !outputs.is_empty() && request[\"include\"] == \"entire transactions\" && beef.is_none() {",
        1,
    ),
    (
        "src/wallet/substrates/result_values/lists.rs",
        "if request[\"include\"] == \"locking scripts\" && locking.is_none() {",
        1,
    ),
    (
        "src/wallet/substrates/result_values/lists.rs",
        "let matches = if request[mode] == \"all\" {",
        1,
    ),
    (
        "src/wallet/substrates/result_values/scalars.rs",
        "if call == \"revealCounterpartyKeyLinkage\" {",
        1,
    ),
    (
        "src/wallet/substrates/result_values/scalars.rs",
        "(_, Some(\"self\" | \"anyone\")) if call == \"revealSpecificKeyLinkage\" => None,",
        1,
    ),
    (
        "src/wallet/substrates/result_values/scalars.rs",
        "if call == \"revealSpecificKeyLinkage\" {",
        1,
    ),
    // The constructors' base URL and originator (#323): the caller's own
    // strings read at construction, the reference's
    // `normalizeWalletHttpBaseUrl` and `isLoopbackHostname`; no answer read.
    (
        "src/wallet/substrates/origin.rs",
        "&& parsed.path() == \"/\"",
        1,
    ),
    (
        "src/wallet/substrates/origin.rs",
        "if parsed.scheme() == \"http\" && !is_loopback_hostname(host) {",
        1,
    ),
    (
        "src/wallet/substrates/origin.rs",
        "normalized == \"localhost\"",
        1,
    ),
    (
        "src/wallet/substrates/origin.rs",
        "|| normalized == \"127.0.0.1\"",
        1,
    ),
    (
        "src/wallet/substrates/origin.rs",
        "|| normalized == \"[::1]\"",
        1,
    ),
    (
        "src/auth/transports/websocket_transport.rs",
        "if !options.base_url.starts_with(\"ws://\") && !options.base_url.starts_with(\"wss://\") {",
        2,
    ),
    (
        "src/auth/transports/http/general.rs",
        "if (lower.starts_with(\"x-bsv-\") || lower == \"authorization\" || lower == \"content-type\")",
        3,
    ),
    (
        "src/auth/transports/http/general.rs",
        "&& !lower.starts_with(\"x-bsv-auth\")",
        1,
    ),
    // #1490: the signed header list's one name rule, read by the client's
    // request and the transport's response (moved from `response_bounds.rs`).
    (
        "src/auth/transports/http/signed_headers.rs",
        "if lower.starts_with(\"x-bsv-\") || lower == \"authorization\" {",
        2,
    ),
    (
        "src/auth/transports/http/signed_headers.rs",
        "if lower.starts_with(\"x-bsv-auth\") {",
        1,
    ),
    (
        "src/auth/transports/http/signed_headers.rs",
        "} else if lower.starts_with(\"content-type\") {",
        1,
    ),
    // #1081, moved by #1490 from `src/auth/clients/request.rs`: the reference's
    // `authenticatedContentType`, a protocol media type, not an error text.
    (
        "src/auth/transports/http/signed_headers.rs",
        "if media_type.to_lowercase() == \"multipart/form-data\" {",
        1,
    ),
    // #416: the response's protocol message-type header, not an error text.
    // SimplifiedFetchTransport.ts:343-346 preserves this exact type.
    (
        "src/auth/transports/http/general.rs",
        "== Some(\"certificateRequest\")",
        1,
    ),
    // The unsigned general answer's body preview (#354): the reference's
    // `#isTextualContent` reads the answer's `Content-Type` header for a
    // `charset=` (`SimplifiedFetchTransport.ts:559`) to choose text or hex
    // for the refusal's preview; a header value, never an error's text, and
    // it decides no class.
    (
        "src/auth/transports/http/unauthenticated.rs",
        "if TEXTUAL.iter().any(|token| lowered.contains(token)) || lowered.contains(\"charset=\") {",
        1,
    ),
    (
        "src/auth/transports/socketio/mod.rs",
        "if data.len() >= 2 && data[0].as_str() == Some(\"authMessage\") {",
        1,
    ),
    (
        "src/transaction/broadcasters/arc.rs",
        "let is_orphan = upper_status.contains(\"ORPHAN\")",
        1,
    ),
    (
        "src/transaction/broadcasters/arc.rs",
        "|| extra_info.is_some_and(|info| info.to_uppercase().contains(\"ORPHAN\"));",
        1,
    ),
    // #1161: the Teranode 2xx verdict reads the orphan rule on the status word
    // alone (where ARC reads `extraInfo` too); the word, not an error's text.
    (
        "src/transaction/broadcasters/teranode.rs",
        "if !ARC_FAILURE_STATUSES.contains(&upper.as_str()) && !upper.contains(\"ORPHAN\") {",
        1,
    ),
    // #98, the overlay facilitators' home: protocol comparisons, none an
    // error's text. The caller's own URL scheme at both doors (the HTTPS
    // facilitators' `allow_http`).
    (
        "src/overlay/facilitators.rs",
        "if !allow_http && url.starts_with(\"http://\") {",
        2,
    ),
    // The answer's `Content-Type` base (`isOctetStream`, #815).
    (
        "src/overlay/facilitators/answer_body.rs",
        "trim_js(base).to_lowercase() == \"application/octet-stream\"",
        1,
    ),
    // The lookup answer's JSON `type` member (`normalizeLookupAnswer`, #768).
    (
        "src/overlay/facilitators/answer_body.rs",
        "Ok(TypeMember(text == \"output-list\"))",
        1,
    ),
    // The STEAK answer's declared `Content-Length` text (#815's fold).
    (
        "src/overlay/facilitators/steak_body.rs",
        "let canonical = declared == b\"0\"",
        1,
    ),
    // A recorded vector's cell selectors in the unit tests.
    (
        "src/overlay/facilitators/answer_body_tests.rs",
        "let binary = cell[\"path\"] == \"binary\";",
        1,
    ),
    (
        "src/overlay/facilitators/answer_body_tests.rs",
        "let read = cell[\"length\"] == \"read\";",
        1,
    ),
    // #98, the storage doors' and AuthFetch's fallback's homes: protocol
    // comparisons, none an error's text. The fallback's claimed-authentication
    // header names (`AuthFetch.ts:680-705`).
    (
        "src/auth/clients/fallback.rs",
        ".any(|name| name.starts_with(\"x-bsv\"))",
        1,
    ),
    // The caller's storage URL path (`normalizeStorageHost`, #1066).
    (
        "src/storage/storage_host.rs",
        "|| !(url.path().is_empty() || url.path() == \"/\")",
        1,
    ),
    // A storage answer's `status` member.
    (
        "src/storage/types.rs",
        "self.status == \"success\"",
        1,
    ),
    // The upload route's required header names and the length text (#1068).
    (
        "src/storage/upload_headers.rs",
        "let canonical = name == \"0\"",
        1,
    ),
    (
        "src/storage/upload_headers.rs",
        "let text = if name == \"content-length\" {",
        1,
    ),
    (
        "src/storage/upload_headers.rs",
        "text == \"0\"",
        1,
    ),
    (
        "src/storage/uploader_send.rs",
        ".any(|(name, _)| name == \"content-type\")",
        1,
    ),
    (
        "src/storage/uploader_send.rs",
        ".any(|(name, _)| name == \"content-length\");",
        1,
    ),
];

fn literal_rhs(tokens: &[arch_support::Token<'_>]) -> bool {
    let mut rest = tokens;
    while rest.first().is_some_and(|t| matches!(t.text, "&" | "(")) {
        rest = &rest[1..];
    }
    rest.first().is_some_and(text_literal)
        || (rest.first().is_some_and(|t| t.text == "Some")
            && rest.get(1).is_some_and(|t| t.text == "(")
            && literal_rhs(&rest[2..]))
}

fn text_literal(token: &arch_support::Token<'_>) -> bool {
    token.literal && !token.text.starts_with('\'') && !token.text.starts_with("b'")
}

fn string_conversion(tokens: &[arch_support::Token<'_>]) -> bool {
    tokens.ends_with_text(&[".", "to_string", "(", ")"])
        || tokens.ends_with_text(&[".", "to_owned", "(", ")"])
}

trait TokenSuffix {
    fn ends_with_text(&self, suffix: &[&str]) -> bool;
}

impl TokenSuffix for [arch_support::Token<'_>] {
    fn ends_with_text(&self, suffix: &[&str]) -> bool {
        self.len() >= suffix.len()
            && self[self.len() - suffix.len()..]
                .iter()
                .zip(suffix)
                .all(|(token, text)| token.text == *text)
    }
}

fn comparison(tokens: &[arch_support::Token<'_>], at: usize) -> bool {
    if arch_support::is_call(tokens, at, &["contains", "starts_with"])
        && tokens.get(at + 1).is_some_and(|t| t.text == "(")
    {
        return literal_rhs(&tokens[at + 2..]);
    }
    if tokens[at].text != "==" {
        return false;
    }
    literal_rhs(&tokens[at + 1..])
        || tokens[..at].last().is_some_and(text_literal)
        || string_conversion(&tokens[..at])
        || tokens[at + 1..]
            .windows(4)
            .take(4)
            .any(|window| string_conversion(window))
}

#[test]
fn transport_code_adds_no_text_classification() {
    let mut sites = Vec::new();
    for source in arch_support::sources() {
        if !HOMES.iter().any(|home| source.path.starts_with(home)) {
            continue;
        }
        let tokens = source.tokens();
        for at in 0..tokens.len() {
            if comparison(&tokens, at) {
                sites.push((
                    source.path.clone(),
                    tokens[at].line,
                    source.line(tokens[at].line).to_owned(),
                ));
            }
        }
    }
    arch_support::check_sites("text classification in a transport", &sites, ALLOWED);
    println!("text comparison exceptions: {} sites", sites.len());
}

#[test]
fn error_text_detection_ignores_formatting_and_operand_order() {
    for text in [
        "error.to_string().contains(\"busy\")",
        "error.to_string() . starts_with ( r#\"busy\"# )",
        "error.to_string() == \"busy\"",
        "\"busy\" == error.to_string()",
        "message == Some(\"busy\")",
        "error.to_string() == expected",
    ] {
        let tokens = arch_support::code_tokens(text, false);
        assert_eq!(
            (0..tokens.len())
                .filter(|at| comparison(&tokens, *at))
                .count(),
            1,
            "missed {text}"
        );
    }
}

/// #347: an allowlist entry that matches no site is refused with the entry in
/// its message, and so is a ceiling above the sites it matches; a matched one
/// passes.
#[test]
fn an_unused_allowlist_entry_reads_red_naming_the_entry() {
    let sites = [
        ("src/a.rs".to_owned(), 3, "if x == \"a\" {".to_owned()),
        ("src/b.rs".to_owned(), 9, "if y == \"b\" {".to_owned()),
    ];
    let allowed = [
        ("src/a.rs", "if x == \"a\" {", 1),
        ("src/b.rs", "if y == \"b\" {", 2),
        ("src/gone.rs", "if z == \"gone\" {", 1),
    ];
    assert_eq!(
        arch_support::site_errors("rule", &sites, &allowed),
        [
            "src/b.rs: allowlist entry `if y == \"b\" {` allows 2 rule sites and matches 1; lower its ceiling to 1",
            "src/gone.rs: allowlist entry `if z == \"gone\" {` matches no rule site; delete the entry",
        ]
    );
    assert!(arch_support::site_errors("rule", &sites, &allowed[..1])
        .iter()
        .all(|e| e.starts_with("src/b.rs:9: rule")));
}

/// The first row or count where section 3 of `docs/ARCH-RULES.md` differs from `ALLOWED`: its
/// table (`ALLOWED` summed by file, in the order each file first appears) and the count of
/// comparisons and files it states, or `None`.
fn first_differing_rules_row(rules: &str) -> Option<String> {
    let section = rules::section(rules, "3.");
    let sums = rules::sums_by_file(ALLOWED.iter().map(|(file, _, ceiling)| (*file, *ceiling)));
    let held: Vec<String> = sums
        .iter()
        .map(|(file, sum)| format!("{file} {sum}"))
        .collect();
    let total: usize = sums.iter().map(|(_, sum)| sum).sum();
    let count = format!("**{total} protocol comparisons in {} files**", sums.len());
    rules::first_differing_row("3.", &rules::row_pairs(section), &held)
        .or_else(|| rules::first_missing_phrase("3.", section, &[count]))
}

#[test]
fn the_rules_table_of_comparisons_equals_the_tests() {
    assert_eq!(first_differing_rules_row(&rules::document()), None);
}

#[test]
fn a_rules_row_that_differs_from_the_comparisons_is_named() {
    let rules = rules::document();
    let row = "| `src/transaction/broadcasters/arc.rs` | 2 |";
    assert!(rules.contains(row), "the plant found no ARC row");
    let changed = rules.replacen(row, "| `src/transaction/broadcasters/arc.rs` | 3 |", 1);
    assert_eq!(
        first_differing_rules_row(&changed).as_deref(),
        Some("docs/ARCH-RULES.md section 3, row 15: the document reads src/transaction/broadcasters/arc.rs 3, the test holds src/transaction/broadcasters/arc.rs 2")
    );
}

//! A type that holds secret material never derives `Debug` (the API read of
//! 2026-11-10, C-DEBUG; widened by the fold of PR #851): a derived `Debug`
//! prints every field, so a `{:?}` in a dependent's log line or panic writes
//! the secret. Such a type writes its own `Debug`, naming itself and
//! redacting (`tests/secret_debug.rs` pins what each prints).
//!
//! What the rule reads, lexically, in every file under `src/`: a `struct` or
//! `enum` of any visibility (`pub`, `pub(crate)`, `pub(super)`, `pub(in ..)`,
//! none) that derives `Debug`, through `#[derive(..)]` written on one line or
//! across several, or through `#[cfg_attr(.., derive(..))]`, with other
//! attributes and comments between the derive and the declaration; it is
//! caught when its name, in snake case, carries a word of
//! `SECRET_TYPE_WORDS`, or when one of its named fields is a word of
//! `SECRET_FIELD_WORDS`; a field name too common to judge alone (`key`, `y`,
//! `token`) is caught too, and each type it catches that holds no secret is
//! listed in `ALLOWED` with the reason it was reviewed (an entry naming no
//! caught type is refused, as the crate's other allowlists refuse).
//!
//! Since the second fold the rule follows the class that change closes (a
//! credential leaves only through a door a caller names) into a header's
//! value and a URL: a field named for a header set or a URL that can carry a
//! credential (`headers`, `required_headers`, `upload_url`, `url`, `uri`,
//! `base_url`, `policy_url`, `storage_url`, `certifier_url`) or ending in
//! `_url`, `_uri`, `_urls` or `_headers` is caught on a deriving type, which
//! then writes its `Debug` through `crate::util::debug_redact` or is in
//! `ALLOWED` with its reason (a published record's URL, a content address).
//!
//! The same rule follows the class into the caller's cryptographic content
//! and the overlay host: a field named `host`, `plaintext`, `ciphertext` or
//! `decrypted_fields` on a deriving type is caught too, and writes its `Debug`
//! through `crate::util::debug_redact` (a host through `Url`; a payload
//! through `Bytes` or `OptBytes`, its length alone; a certificate's decrypted
//! fields through `RedactedMap` or `OptionRedactedMap`, their names alone) or
//! is in `ALLOWED`. The `data` of a key-related call is the caller's content
//! too, but `data` says nothing of its own outside that place: the
//! `key_args!` macro marks each such field `redact bytes` or `redact opt`, and
//! the third machine below requires the marker; the derived rule leaves `data`
//! alone.
//!
//! A URL field's name, for both machines, is a name one of whose
//! `_`-separated words is `url`, `uri`, `urls` or `uris`, in any letter case
//! (`is_url_field`: `urls`, `url_override`, `base_url_override`,
//! `redirect_uri`, `uri_template`; never `urlish`).
//!
//! A hand-written `Debug` is read by the second machine below (the
//! derived-type rule above reads a `#[derive(Debug)]`, never a `fmt` body), in
//! two tests. `no_hand_written_debug_prints_a_url_field_without_redacting_1624`
//! reads every `.field("<name>", <value>)` under `src/` (on one line or
//! several, the name a plain or a raw string, under any `cfg` but `test`) and
//! takes it as a field that must be redacted when its name is a URL field's,
//! the overlay `host`, or a content field, or when its value names an
//! identifier that is; such a field is refused unless its value, after its
//! `&`, is one call, whole, of a `crate::util::debug_redact` wrapper (`Url`,
//! `OptionUrl`, `Bytes`, `OptBytes`, `RedactedMap`, `OptionRedactedMap`)
//! written by the path `crate::util::debug_redact::` or by the bare name a
//! `use` of that path binds in the file (no other `use` binding the name, the
//! file declaring no item of it). A redacting name beside the value is no route: `url::Url`,
//! another crate's type, a wrapper taken apart (`Url(..).0`) and a wrapper in
//! a tuple beside the raw text are each refused.
//! `a_hand_written_debug_of_a_url_holding_type_uses_no_form_the_rule_cannot_read_1624`
//! reads a fixed set of forms and refuses the rest: in the hand-written
//! `Debug` of a type with a URL field (or of a type a macro's parameter
//! names), the formatter (the `fmt` parameter, which must be a plain name) is
//! used only to open `<f>.debug_struct("<name>")`, then
//! `.field("<name>", <value>)` any number of times, then `.finish()` or
//! `.finish_non_exhaustive()`, each name a string literal without an escape.
//! Every other use of the formatter in that body is refused as a form this
//! check does not read, by file and line: another method on the formatter or
//! on the chain (`pad`, `pad_integral`, `write_str`, `field_with`,
//! `debug_map`), a turbofish on a call of the chain (`field::<_>`), the
//! formatter handed to a macro (`write!(f, ..)`), to a function
//! (`show(&self.url, f)`, `self.url.fmt(f)`) or to a closure, or bound to
//! another name. There is no list of refused forms. A type that needs another
//! form is a row of `FORM_ALLOWED` with its reason and its count of forms,
//! a count that is not the tree's refused as stale; one row today, the
//! `key_args!` macro's.
//! `a_file_with_a_url_debug_binds_the_wrapper_names_only_in_the_forms_read_1624`
//! holds the wrapper's name the same way: in a file with such a `Debug` or
//! with a `.field(..)` the first test reads as a URL's, `Url` and
//! `OptionUrl` stand only as a leaf of a `use crate::util::debug_redact::..`
//! with no `as` (at the file's top or inside a `fn`), by the full path
//! `crate::util::debug_redact::<name>`, as a bare call after `&`, `(` or `,`,
//! or as a later segment of another path (`WsError::Url(_)`, which binds no
//! bare name), and the file holds no glob import in any scope; any other
//! place of either name (a `let`, a `fn`, a `type`, a `struct`, a `mod`, a
//! `use` of another path, a `use` binding either name through `as`, plain or
//! raw (`as r#Url`), or through `::{self}`, a macro definition, a generic or
//! a function's parameter) is refused, wherever it stands: this check
//! resolves no scope.
//! `no_source_writes_a_raw_identifier_or_a_header_the_readers_cannot_follow_1624`
//! refuses, by file and line anywhere under `src/`, what the readers cannot
//! follow: a raw identifier (they take `r#Url` for a name `r`, `r#T` for a
//! type `r`, `r#base_url` for no field at all), and the header of an
//! `impl .. Debug for ..` or of a braced `struct` or `enum` that holds a `[`,
//! a `;` or a `{` between its keyword and its body's brace (an array type, a
//! const expression in its generics or its `where` clause), where their scan
//! stops and skips the type. Each refusal of the three tests is planted
//! (`the_form_rule_refuses_each_form_the_url_rule_cannot_read_1624`,
//! `the_wrapper_name_rule_refuses_each_binding_it_does_not_read_1624`,
//! `the_readers_refuse_a_raw_identifier_and_a_header_they_cannot_follow_1624`,
//! `the_form_rule_allowance_holds_its_count_1624`). A hand-written `Debug`
//! that prints any other field raw is caught only for the types
//! `tests/secret_debug.rs` formats.
//!
//! What the second machine cannot see, stated: it reads field names and the
//! text of hand-written impls; it resolves no types and reads no field's
//! type, so a URL held in a field whose name says nothing of it is outside
//! it, whatever its type (`endpoint: url::Url` is outside it,
//! `.field("endpoint", &self.inner)` too), and so is a derived `Debug` of
//! such a field. A `url::Url` in a public signature or a bare `pub` field is
//! refused by `tests/arch_no_foreign_type_843d23.rs`, which reads no private
//! field. Outside it too: a URL in a tuple struct or in a type a macro defines (the
//! form test reads named fields of a `struct` or `enum` written in the
//! source); a body a macro writes from tokens it does not see (`$f`); two
//! types of one name are one type to it (it holds the `Debug` of both).
//!
//! What it cannot see, stated: a tuple struct is read by its name alone (a
//! `struct Material(pub [u8; 32])` passes); a field whose name says nothing
//! (`bytes`, `inner`) passes; a type defined by a macro passes. The reader's
//! own shape also passes, read by name alone: an enum variant's fields
//! (`Variant { seed: .. }`, one level deeper than a struct's); a braced body
//! whose `{` is not on the declaration's line (a `where` clause) or that
//! closes on it (`struct S { key: u8 }`); a field not exactly four spaces
//! deeper than its type; a derive naming `Debug` by another path
//! (`fmt::Debug`); a blank line between the attributes and the type. None of
//! these held a secret field in `src/` at the rule read of 2026-11-10.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

/// Words that mark a type name (in snake case) as holding a secret.
const SECRET_TYPE_WORDS: &[&str] = &[
    "mnemonic",
    "private_key",
    "secret",
    "seed",
    "entropy",
    "wif",
    "xprv",
    "symmetric_key",
    "key_shares",
    "point_in_finite_field",
    "polynomial",
    "drbg",
    "key_deriver",
    "proto_wallet",
    "extended_key",
    "passphrase",
    "password",
    "credential",
];

/// Field names that hold a secret, or may: the list of the fold's brief and
/// what a grep of `src/` for secret-sounding field names showed (the
/// derivers' `private_key_cache` and `symmetric_key_cache`, `privkey`).
const SECRET_FIELD_WORDS: &[&str] = &[
    "secret",
    "seed",
    "entropy",
    "wif",
    "xprv",
    "mnemonic",
    "passphrase",
    "password",
    "phrase",
    "root_key",
    "private_key",
    "privkey",
    "private_key_cache",
    "symmetric_key_cache",
    "chain_code",
    "words",
    "share",
    "shares",
    "api_key",
    "auth_token",
    "token",
    "key",
    "y",
    // The second fold's class: a header set and a URL that can carry a
    // credential (a header's value; a URL's user info, query, fragment).
    "headers",
    "required_headers",
    "upload_url",
    "url",
    "uri",
    "base_url",
    "policy_url",
    "storage_url",
    "certifier_url",
    // The content and host class: the caller's cryptographic content (a
    // plaintext, a ciphertext, a certificate's decrypted fields) and the
    // overlay host, each printed through `crate::util::debug_redact` so a
    // derived `Debug` cannot write the bytes, the values or the host's
    // user info, query and fragment.
    "host",
    "plaintext",
    "ciphertext",
    "decrypted_fields",
];

/// Field-name suffixes of the same class, so a header set or URL nobody
/// listed is caught too: every derived-`Debug` field whose name ends in one
/// is refused unless its type is in `ALLOWED` (the second fold's grep found
/// 25 such fields on 14 types; 11 are reviewed below and 3 write their own
/// `Debug` through `debug_redact`). A URL is caught by `is_url_field` as
/// well, wherever its word stands in the name (#1624).
const SECRET_FIELD_SUFFIXES: &[&str] = &["_url", "_uri", "_urls", "_headers"];

/// `(path, type, reason)`: a type the rule catches that was reviewed and
/// holds no secret. Each entry must still catch its type.
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "src/kvstore/interpreter.rs",
        "KVStoreContext",
        "`key` is the store's key name, public on the token",
    ),
    (
        "src/kvstore/interpreter.rs",
        "KVStoreFields",
        "`key` is the store's key name, public on the token",
    ),
    (
        "src/kvstore/token_validation.rs",
        "AuthenticatedToken",
        "`key` is the store's key name, public on the token",
    ),
    (
        "src/kvstore/types.rs",
        "KVStoreEntry",
        "`key` is the key name, `token` the on-chain token (outpoint, BEEF)",
    ),
    (
        "src/kvstore/types.rs",
        "KVStoreQuery",
        "`key` is a lookup's key name",
    ),
    (
        "src/primitives/symmetric_tests.rs",
        "TestVector",
        "a published AES-GCM test vector's key, plaintext and ciphertext, under cfg(test)",
    ),
    (
        "src/registry/types.rs",
        "RegistryRecord",
        "`token` is the on-chain registry token (txid, output, script)",
    ),
    (
        "src/wallet/wire/validation.rs",
        "Refusal",
        "`words` is an error's text, not a phrase",
    ),
    // The second fold's URL class: URLs of a published record (a contact,
    // an identity certificate, an on-chain registry or overlay definition) or
    // a content address, public on the record, never an endpoint a caller
    // configures with a credential.
    (
        "src/identity/contacts_record.rs",
        "ContactRecord",
        "`avatar_url`, `badge_*_url`: the contact record's published image and link",
    ),
    (
        "src/identity/types.rs",
        "DisplayableIdentity",
        "`avatar_url`, `badge_*_url`: an identity's published image and link",
    ),
    (
        "src/identity/types.rs",
        "Contact",
        "`avatar_url`, `badge_*_url`: the contact record's published image and link",
    ),
    (
        "src/wallet/types/certificates.rs",
        "IdentityCertifier",
        "`icon_url`: a certifier's published icon (BRC-100 discovery result)",
    ),
    (
        "src/overlay/types.rs",
        "ServiceMetadata",
        "`icon_url`, `info_url`: an overlay service's published metadata",
    ),
    (
        "src/registry/types/definitions.rs",
        "BasketDefinitionData",
        "`icon_url`, `documentation_url`: an on-chain registry definition's fields",
    ),
    (
        "src/registry/types/definitions.rs",
        "ProtocolDefinitionData",
        "`icon_url`, `documentation_url`: an on-chain registry definition's fields",
    ),
    (
        "src/registry/types/definitions.rs",
        "CertificateDefinitionData",
        "`icon_url`, `documentation_url`: an on-chain registry definition's fields",
    ),
    (
        "src/storage/types.rs",
        "UploadFileResult",
        "`uhrp_url`: a content address, `uhrp://` and the file's hash",
    ),
    (
        "src/storage/types.rs",
        "UploadMetadata",
        "`uhrp_url`: a content address, `uhrp://` and the file's hash",
    ),
];

fn snake(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn field_name(line: &str) -> Option<&str> {
    let t = strip_visibility(line.trim_start());
    let (name, rest) = t.split_once(':')?;
    let name = name.trim();
    (!rest.starts_with(':')
        && !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then_some(name)
}

/// `t` without a leading `pub`, `pub(crate)`, `pub(super)` or `pub(in ..)`.
fn strip_visibility(t: &str) -> &str {
    if let Some(rest) = t.strip_prefix("pub(") {
        return rest.split_once(')').map_or(t, |(_, r)| r.trim_start());
    }
    t.strip_prefix("pub ").unwrap_or(t)
}

/// The bracket depth an attribute line leaves open.
fn depth(line: &str) -> i32 {
    line.chars().fold(0, |d, c| match c {
        '[' | '(' => d + 1,
        ']' | ')' => d - 1,
        _ => d,
    })
}

/// The attribute starting at line `i`, joined over its lines, and the index
/// of the line after it.
fn attribute(lines: &[&str], i: usize) -> (String, usize) {
    let mut text = lines[i].trim().to_owned();
    let mut open = depth(lines[i]);
    let mut j = i + 1;
    while open > 0 && j < lines.len() {
        text.push(' ');
        text.push_str(lines[j].trim());
        open += depth(lines[j]);
        j += 1;
    }
    (text, j)
}

/// Whether an attribute's text derives `Debug`: a `derive(..)` list, at the
/// top or inside a `cfg_attr(..)`, naming `Debug` or a path to it.
fn derives_debug(attr: &str) -> bool {
    let mut rest = attr;
    while let Some(at) = rest.find("derive(") {
        let list = &rest[at + "derive(".len()..];
        let end = list.find(')').unwrap_or(list.len());
        if list[..end]
            .split(',')
            .any(|d| matches!(d.trim(), "Debug" | "std::fmt::Debug" | "core::fmt::Debug"))
        {
            return true;
        }
        rest = &list[end..];
    }
    false
}

/// `(line, type, reasons)` of every type in `text` that derives `Debug` and
/// matches the secret list.
fn findings(text: &str) -> Vec<(usize, String, Vec<String>)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if !lines[i].trim_start().starts_with("#[") {
            i += 1;
            continue;
        }
        // The attributes and comments above one declaration, read whole.
        let mut debug = false;
        let mut j = i;
        while j < lines.len() {
            let u = lines[j].trim_start();
            if u.starts_with("#[") {
                let (attr, next) = attribute(&lines, j);
                debug |= derives_debug(&attr);
                j = next;
            } else if u.starts_with("//") {
                j += 1;
            } else {
                break;
            }
        }
        i = j.max(i + 1);
        if !debug {
            continue;
        }
        let Some(decl) = lines.get(j).map(|l| l.trim_start()) else {
            continue;
        };
        let item = strip_visibility(decl);
        let Some(rest) = item
            .strip_prefix("struct ")
            .or_else(|| item.strip_prefix("enum "))
        else {
            continue;
        };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let mut reasons = Vec::new();
        let snake_name = snake(&name);
        for word in SECRET_TYPE_WORDS {
            if snake_name.contains(word) {
                reasons.push(format!("name has `{word}`"));
            }
        }
        // A braced body: the fields until the closing brace at the
        // declaration's indentation. A unit or tuple struct has none.
        if decl.trim_end().ends_with('{') {
            let indent = lines[j].len() - decl.len();
            for body in &lines[j + 1..] {
                let b = body.trim_start();
                if b.starts_with('}') && body.len() - b.len() == indent {
                    break;
                }
                if body.len() - b.len() != indent + 4 {
                    continue;
                }
                if let Some(field) = field_name(body) {
                    if SECRET_FIELD_WORDS.contains(&field)
                        || SECRET_FIELD_SUFFIXES.iter().any(|s| field.ends_with(s))
                        || is_url_field(field)
                    {
                        reasons.push(format!("field `{field}`"));
                    }
                }
            }
        }
        if !reasons.is_empty() {
            out.push((j + 1, name, reasons));
        }
    }
    out
}

#[test]
fn no_type_holding_a_secret_derives_debug() {
    let sources = arch_support::sources();
    let mut bad = Vec::new();
    for source in &sources {
        for (line, name, reasons) in findings(&source.text) {
            if ALLOWED
                .iter()
                .any(|(p, n, _)| *p == source.path && *n == name)
            {
                continue;
            }
            bad.push(format!(
                "{}:{line}: `{name}` derives Debug ({}); write a redacting Debug",
                source.path,
                reasons.join(", ")
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    for (path, name, _) in ALLOWED {
        assert!(
            sources
                .iter()
                .any(|s| s.path == *path && findings(&s.text).iter().any(|f| f.1 == *name)),
            "stale allowance: {path} {name}"
        );
    }
}

#[test]
fn the_rule_reads_names_fields_and_derives() {
    let text = r#"
#[derive(Debug, Clone)]
pub struct Mnemonic {
    words: Vec<String>,
}

/// Doc.
#[derive(Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Options {
    pub digits: u32,
    pub seed: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct P2PK;

impl P2PK {
    pub fn unlock(private_key: &PrivateKey) {}
}

#[derive(Debug)]
pub struct Plain {
    pub label: String,
    inner: Inner {
        seed: u8,
    },
}

#[derive(Clone)]
pub struct SymmetricKey {
    key: [u8; 32],
}

#[derive(Debug)]
pub enum PrivateKeyForm {
    Hex,
}
"#;
    let found: Vec<(String, Vec<String>)> =
        findings(text).into_iter().map(|(_, n, r)| (n, r)).collect();
    assert_eq!(
        found,
        vec![
            (
                "Mnemonic".to_owned(),
                vec!["name has `mnemonic`".to_owned(), "field `words`".to_owned()]
            ),
            ("Options".to_owned(), vec!["field `seed`".to_owned()]),
            (
                "PrivateKeyForm".to_owned(),
                vec!["name has `private_key`".to_owned()]
            ),
        ]
    );
}

/// The cold read's five misses of `508283f5`'s rule, each planted: every one
/// is caught now (each was RED against that rule's reader, the fold's log).
#[test]
fn the_widened_rule_catches_the_cold_reads_five_misses() {
    let planted = [
        // A derive split over lines.
        ("#[derive(\n    Clone,\n    Debug,\n)]\npub struct Wallet {\n    pub seed: Vec<u8>,\n}\n", "Wallet"),
        // A derive under cfg_attr.
        ("#[cfg_attr(feature = \"x\", derive(Clone, Debug))]\npub struct Holder {\n    pub passphrase: String,\n}\n", "Holder"),
        // A crate-visible type.
        ("#[derive(Debug)]\npub(crate) struct Seeded {\n    pub(crate) label: String,\n}\n", "Seeded"),
        // A tuple struct, by its name, private.
        ("#[derive(Debug, Clone)]\nstruct SecretBytes([u8; 32]);\n", "SecretBytes"),
        // Raw bytes under ordinary field names.
        ("#[derive(Debug)]\npub struct Material {\n    private_key: [u8; 32],\n    key: Vec<u8>,\n}\n", "Material"),
        // A credential, an attribute between the derive and the type.
        ("#[derive(Debug, Clone)]\n#[deprecated(\n    since = \"0.9.0\",\n    note = \"x\"\n)]\npub struct Config {\n    pub api_key: Option<String>,\n    pub auth_token: Option<String>,\n}\n", "Config"),
    ];
    let missed: Vec<&str> = planted
        .iter()
        .filter(|(text, name)| !findings(text).iter().any(|f| f.1 == *name))
        .map(|(_, name)| *name)
        .collect();
    assert!(missed.is_empty(), "not caught: {missed:?}");
    // And still not caught: what it states it cannot see.
    let unseen = "#[derive(Debug)]\npub struct Material(pub [u8; 32]);\n\n#[derive(Debug)]\npub struct Blob {\n    bytes: Vec<u8>,\n}\n";
    assert_eq!(
        findings(unseen),
        [] as [(
            usize,
            std::string::String,
            std::vec::Vec<std::string::String>
        ); 0]
    );
}

/// The second fold's class, each arm planted: a header set and a URL under
/// every listed name and each suffix (each RED against the first fold's
/// lists, the fold's log), and a field of neither shape still not caught.
#[test]
fn the_rule_catches_a_derived_header_set_or_url() {
    let planted = [
        "headers: Vec<(String, String)>",
        "required_headers: HashMap<String, String>",
        "upload_url: String",
        "url: String",
        "uri: String",
        "base_url: Option<String>",
        "policy_url: String",
        "storage_url: String",
        "certifier_url: Option<String>",
        "callback_url: String",
        "redirect_uri: String",
        "mirror_urls: Vec<String>",
        "response_headers: IndexMap<String, String>",
        // A URL word at any place of the name (`is_url_field`, #1624).
        "urls: Vec<String>",
        "uris: Vec<String>",
        "url_override: Option<String>",
        "uri_template: String",
        "mirror_uris: Vec<String>",
    ];
    let missed: Vec<&str> = planted
        .iter()
        .filter(|field| {
            let text =
                format!("#[derive(Debug, Clone)]\npub struct Planted {{\n    pub {field},\n}}\n");
            !findings(&text).iter().any(|f| f.1 == "Planted")
        })
        .copied()
        .collect();
    assert!(missed.is_empty(), "not caught: {missed:?}");
    let unseen = "#[derive(Debug)]\npub struct Plain {\n    pub urlish: String,\n    pub header: String,\n}\n";
    assert_eq!(
        findings(unseen),
        [] as [(
            usize,
            std::string::String,
            std::vec::Vec<std::string::String>
        ); 0]
    );
}

/// The content and host class on the derived-type rule, each field planted: a
/// `host`, a `plaintext`, a `ciphertext` and a `decrypted_fields` on a
/// deriving type is caught, and a field of none of these shapes is not.
#[test]
fn the_rule_catches_a_derived_content_or_host_field_1669() {
    let planted = [
        "host: String",
        "plaintext: Vec<u8>",
        "ciphertext: Vec<u8>",
        "decrypted_fields: IndexMap<String, String>",
    ];
    let missed: Vec<&str> = planted
        .iter()
        .filter(|field| {
            let text =
                format!("#[derive(Debug, Clone)]\npub struct Planted {{\n    pub {field},\n}}\n");
            !findings(&text).iter().any(|f| f.1 == "Planted")
        })
        .copied()
        .collect();
    assert!(missed.is_empty(), "not caught: {missed:?}");
    // A field of no secret shape is not caught: `host_count` is not `host`,
    // and `data` is a field that says nothing of its own (the key_args! marker
    // guards a key-related call's `data`, not the derived rule).
    let unseen = "#[derive(Debug)]\npub struct Plain {\n    pub host_count: u32,\n    pub data: Vec<u8>,\n}\n";
    assert_eq!(
        findings(unseen),
        [] as [(
            usize,
            std::string::String,
            std::vec::Vec<std::string::String>
        ); 0]
    );
}

// ---------------------------------------------------------------------------
// The second machine: a hand-written `Debug` that prints a URL field. The
// derived-type rule above reads a `#[derive(Debug)]` and states it cannot
// read a `fmt` body; this reads the `.field("name", value)` calls of a
// hand-written `Debug` and refuses a URL field whose value is not built by
// `crate::util::debug_redact`'s wrappers, and it refuses, in the `Debug` of a
// type that holds a URL field, each form of printing that is no such call.
// ---------------------------------------------------------------------------

use std::collections::BTreeSet;

use arch_support::{Source, Token};

/// The words that make a field's name a URL's.
const URL_WORDS: &[&str] = &["url", "uri", "urls", "uris"];

/// Whether a name is a URL field's, one that can carry a credential in its
/// user info, query or fragment: one of its `_`-separated words is `url`,
/// `uri`, `urls` or `uris`, in any letter case (`url`, `urls`, `base_url`,
/// `base_url_override`, `url_override`, `redirect_uri`, `uri_template`,
/// `mirror_uris`; not `urlish`, not `curl`).
fn is_url_field(name: &str) -> bool {
    name.split('_')
        .any(|word| URL_WORDS.iter().any(|w| word.eq_ignore_ascii_case(w)))
}

/// The field names of the content class: the caller's cryptographic content,
/// printed through `Bytes`/`OptBytes` (a payload) or `RedactedMap`/
/// `OptionRedactedMap` (a certificate's decrypted fields).
const CONTENT_FIELDS: &[&str] = &["plaintext", "ciphertext", "decrypted_fields"];

/// Whether a field must be redacted in a hand-written `Debug`: a URL field, the
/// overlay `host` (a URL, routed through `Url`), or a content field. A
/// key-related call's `data` field is redacted through the `key_args!` marker
/// (`every_key_args_content_field_is_marked_redact_1669`), not here, so `data`
/// is not a content field for this reader; outside that macro `data` is a
/// field that says nothing of its own.
fn must_redact(name: &str) -> bool {
    is_url_field(name) || name == "host" || CONTENT_FIELDS.contains(&name)
}

/// The redacting wrappers of `crate::util::debug_redact`: a field that must be
/// redacted (a URL, the overlay host, or cryptographic content) is routed when
/// its value is one whole call of one of these, built around the field. `Url`
/// and `OptionUrl` quote a URL with its user info, query and fragment redacted
/// (the host routes through them); `Bytes` and `OptBytes` print a payload's
/// length alone; `RedactedMap` and `OptionRedactedMap` print a map's names and
/// redact its values.
const REDACTING_WRAPPERS: &[&str] = &[
    "Url",
    "OptionUrl",
    "Bytes",
    "OptBytes",
    "RedactedMap",
    "OptionRedactedMap",
];

/// The module the wrappers live in, as a path's segments.
const REDACT_MODULE: &[&str] = &["crate", "util", "debug_redact"];

/// The item keywords that declare a name.
const DECLARING: &[&str] = &[
    "struct", "enum", "union", "type", "fn", "trait", "const", "static", "mod",
];

/// One `use` tree's leaves, pushed as `(path, bound name)`: `a::{b, c as d}`
/// under no prefix gives `(a::b, b)` and `(a::c, d)`; a glob gives
/// `(a::*, *)`.
fn use_tree<'a>(tree: &[Token<'a>], prefix: &[&'a str], out: &mut Vec<(Vec<&'a str>, &'a str)>) {
    let mut path = prefix.to_vec();
    let mut at = 0;
    while let Some(token) = tree.get(at) {
        match token.text {
            "::" => at += 1,
            "{" => {
                let end = arch_support::group_end(tree, at);
                let inner = &tree[at + 1..end.saturating_sub(1).max(at + 1)];
                let (mut from, mut depth) = (0, 0usize);
                for (k, t) in inner.iter().enumerate() {
                    match t.text {
                        "{" => depth += 1,
                        "}" => depth = depth.saturating_sub(1),
                        "," if depth == 0 => {
                            use_tree(&inner[from..k], &path, out);
                            from = k + 1;
                        }
                        _ => {}
                    }
                }
                use_tree(&inner[from..], &path, out);
                return;
            }
            "as" => {
                if let Some(name) = tree.get(at + 1) {
                    out.push((path, name.text));
                }
                return;
            }
            segment => {
                path.push(segment);
                at += 1;
            }
        }
    }
    if path.len() > prefix.len() {
        if let Some(&name) = path.last() {
            out.push((path, name));
        }
    }
}

/// `(path, bound name)` of every name the `use` declarations of a file bind,
/// in whatever scope they stand.
fn use_bindings<'a>(tokens: &[Token<'a>]) -> Vec<(Vec<&'a str>, &'a str)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < tokens.len() {
        // `use<..>` after `impl` is a capture list, no declaration.
        if tokens[at].text != "use" || tokens.get(at + 1).is_some_and(|t| t.text == "<") {
            at += 1;
            continue;
        }
        let end = (at + 1..tokens.len())
            .find(|&k| tokens[k].text == ";")
            .unwrap_or(tokens.len());
        use_tree(&tokens[at + 1..end], &[], &mut out);
        at = end + 1;
    }
    out
}

/// The wrappers a bare name reaches in a file: a name of
/// `REDACTING_WRAPPERS` that a `use crate::util::debug_redact::..` binds
/// under its own name, that no other `use` of the file binds (another
/// crate's `Url`, a renamed item) and that the file declares no item of. A
/// glob import brings none: the name is written.
fn wrappers_in_scope(tokens: &[Token<'_>]) -> Vec<&'static str> {
    let bindings = use_bindings(tokens);
    REDACTING_WRAPPERS
        .iter()
        .copied()
        .filter(|wrapper| {
            let bound: Vec<&Vec<&str>> = bindings
                .iter()
                .filter(|(_, name)| name == wrapper)
                .map(|(path, _)| path)
                .collect();
            let from_the_module = |path: &Vec<&str>| {
                path.split_last()
                    .is_some_and(|(last, head)| last == wrapper && head == REDACT_MODULE)
            };
            let declared = tokens
                .windows(2)
                .any(|w| DECLARING.contains(&w[0].text) && w[1].text == *wrapper);
            !bound.is_empty() && bound.into_iter().all(from_the_module) && !declared
        })
        .collect()
}

/// `(line, form)` of each place a file writes or binds `Url` or `OptionUrl`
/// in a form this check does not read. The forms read are the ones the tree
/// uses: a leaf of a `use crate::util::debug_redact::..` with no `as` (at the
/// file's top or inside a `fn`), the full path
/// `crate::util::debug_redact::<name>`, a bare call `<name>(..)` after `&`,
/// `(` or `,`, and a later segment of another path (`WsError::Url(_)`),
/// which binds no bare name. Any other place of the name is refused (a `let`, a `fn`,
/// a `type`, a `struct`, a `mod`, a `use` of another path or with `as`, a
/// macro definition, a generic parameter), and so is a glob import in any
/// scope of the file, which may bind either name unwritten. This check
/// resolves no scope: a binding is refused wherever it stands, whether or not
/// it is in scope at the call.
fn unread_wrapper_names(tokens: &[Token<'_>]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut in_use = vec![false; tokens.len()];
    let mut at = 0;
    while at < tokens.len() {
        if tokens[at].text != "use" || tokens.get(at + 1).is_some_and(|t| t.text == "<") {
            at += 1;
            continue;
        }
        let end = (at + 1..tokens.len())
            .find(|&k| tokens[k].text == ";")
            .unwrap_or(tokens.len());
        let decl = &tokens[at + 1..end];
        let mut bindings = Vec::new();
        use_tree(decl, &[], &mut bindings);
        if bindings.iter().any(|(_, name)| *name == "*") {
            out.push((tokens[at].line, format!("{NOT_READ}: a glob import")));
        }
        for (k, token) in decl.iter().enumerate() {
            if token.literal || !REDACTING_WRAPPERS.contains(&token.text) {
                continue;
            }
            in_use[at + 1 + k] = true;
            // The name bound through `as`, written plain or raw (`as r#Url`:
            // `use_tree` takes `r` for the bound name).
            let raw = k >= 2 && decl[k - 1].text == "#" && decl[k - 2].text == "r";
            let name_at = if raw { k - 2 } else { k };
            let renamed = decl.get(k + 1).is_some_and(|t| t.text == "as")
                || name_at
                    .checked_sub(1)
                    .and_then(|p| decl.get(p))
                    .is_some_and(|t| t.text == "as");
            // `..::Url::{self}` binds the name through `self`, a leaf
            // `use_tree` names `self`.
            let through_self = decl.get(k + 1).is_some_and(|t| t.text == "::")
                && decl.get(k + 2).is_some_and(|t| t.text == "{")
                && decl[k + 2..arch_support::group_end(decl, k + 2)]
                    .iter()
                    .any(|t| t.text == "self");
            let from_the_module =
                bindings
                    .iter()
                    .filter(|(_, n)| *n == token.text)
                    .all(|(path, _)| {
                        path.split_last().is_some_and(|(last, head)| {
                            *last == token.text && head == REDACT_MODULE
                        })
                    });
            if renamed || through_self || !from_the_module {
                out.push((
                    token.line,
                    format!("{NOT_READ}: `{}` in a `use`", token.text),
                ));
            }
        }
        at = end + 1;
    }
    for (at, token) in tokens.iter().enumerate() {
        if in_use[at] || token.literal || !REDACTING_WRAPPERS.contains(&token.text) {
            continue;
        }
        let before = |n: usize| at.checked_sub(n).map_or("", |k| tokens[k].text);
        let full_path = (1..=6)
            .map(before)
            .eq(["::", "debug_redact", "::", "util", "::", "crate"])
            && before(7) != "::";
        let bare_call = matches!(before(1), "&" | "(" | ",")
            && tokens.get(at + 1).is_some_and(|t| t.text == "(");
        // A later segment of another path (`WsError::Url(_)`) names a member
        // of that path and binds no bare name; a value written so is no
        // route (`routes_through_debug_redact`).
        let member = !full_path && before(1) == "::";
        if !full_path && !bare_call && !member {
            out.push((token.line, format!("{NOT_READ}: `{}`", token.text)));
        }
    }
    out
}

/// Whether a `.field(..)` value is routed through `crate::util::debug_redact`:
/// after its leading `&`s the value is one call, whole, of `Url` or
/// `OptionUrl`, written by the module's full path
/// (`crate::util::debug_redact::Url(..)`) or by the bare name a `use` of that
/// path brings into the file (`in_scope`). A redacting name anywhere else in
/// the value is no route: `url::Url::parse(..)` is another crate's type,
/// `Url(..).0` takes the wrapper apart, `(&self.url, Url(..))` prints the raw
/// text beside it.
fn routes_through_debug_redact(value: &[Token<'_>], in_scope: &[&str]) -> bool {
    let borrows = value.iter().take_while(|t| t.text == "&").count();
    let value = &value[borrows..];
    let Some(open) = value.iter().position(|t| t.text == "(") else {
        return false;
    };
    if arch_support::group_end(value, open) != value.len() {
        return false;
    }
    let path: Vec<&str> = value[..open].iter().map(|t| t.text).collect();
    match path.as_slice() {
        [name] => in_scope.contains(name),
        ["crate", "::", "util", "::", "debug_redact", "::", name] => {
            REDACTING_WRAPPERS.contains(name)
        }
        _ => false,
    }
}

/// A `.field(..)` name's text when its token is a string literal this reader
/// takes whole: a plain or a raw string with no backslash in it (an escape
/// could spell a URL word unseen).
fn field_name_text<'a>(token: &Token<'a>) -> Option<&'a str> {
    if !token.literal {
        return None;
    }
    let text = token.text.strip_prefix('r').unwrap_or(token.text);
    let text = text
        .trim_matches('#')
        .strip_prefix('"')?
        .strip_suffix('"')?;
    (!text.contains('\\')).then_some(text)
}

/// The name, its line and the value of the `.field("<name>", <value>)` call
/// at `tokens[at]`: a call of `field` on a receiver, its first argument a
/// string literal read whole (`field_name_text`), a comma, then the value's
/// tokens to the call's close, on one line or several, a trailing comma left
/// out. `None` for any other token and any other `field(..)` (a
/// `debug_tuple`'s, one named by a macro's parameter or a constant).
fn named_field<'t, 'a>(
    tokens: &'t [Token<'a>],
    at: usize,
) -> Option<(&'a str, usize, &'t [Token<'a>])> {
    if !arch_support::is_call(tokens, at, &["field"]) {
        return None;
    }
    let open = at + 1;
    if tokens.get(open)?.text != "(" {
        return None;
    }
    let name_token = tokens.get(open + 1)?;
    let name = field_name_text(name_token)?;
    if tokens.get(open + 2)?.text != "," {
        return None;
    }
    let end = arch_support::group_end(tokens, open);
    let mut value = tokens.get(open + 3..end.saturating_sub(1))?;
    if let [rest @ .., last] = value {
        if last.text == "," {
            value = rest;
        }
    }
    Some((name, name_token.line, value))
}

/// One `.field("<name>", <value>)` the rule reads as a URL's.
struct UrlField {
    line: usize,
    name: String,
    /// Whether its value is built by the redacting wrappers.
    routed: bool,
}

/// Every `.field("<name>", <value>)` in `source` that prints a URL: its name
/// is a URL field's, or its value names an identifier that is
/// (`.field("endpoint", &self.base_url)`), each with whether the value is
/// routed through `crate::util::debug_redact`.
fn hand_written_url_fields(source: &Source) -> Vec<UrlField> {
    let tokens = source.tokens();
    let in_scope = wrappers_in_scope(&tokens);
    (0..tokens.len())
        .filter_map(|at| named_field(&tokens, at))
        .filter(|(name, _, value)| {
            must_redact(name) || value.iter().any(|t| !t.literal && must_redact(t.text))
        })
        .map(|(name, line, value)| UrlField {
            line,
            name: name.to_owned(),
            routed: routes_through_debug_redact(value, &in_scope),
        })
        .collect()
}

/// `(line, field name)` of every URL field of `source` printed raw.
fn hand_written_url_fields_printed_raw(source: &Source) -> Vec<(usize, String)> {
    hand_written_url_fields(source)
        .into_iter()
        .filter(|field| !field.routed)
        .map(|field| (field.line, field.name))
        .collect()
}

/// `(path, field name)`: a hand-written `Debug` that prints a URL field raw
/// and was reviewed as a published-record URL that may print whole. Each
/// entry must still match a site. Empty today: every site routes its URL
/// through `crate::util::debug_redact`.
const URL_FIELD_ALLOWED: &[(&str, &str)] = &[];

/// `(path, field name)`: two sites the rule must read as routed, so a reader
/// gone blind fails here and not in silence.
const URL_FIELD_READ: &[(&str, &str)] = &[
    ("src/auth/transports/http.rs", "base_url"),
    (
        "src/transaction/chain_trackers/whatsonchain.rs",
        "base_url_override",
    ),
];

#[test]
fn no_hand_written_debug_prints_a_url_field_without_redacting_1624() {
    let sources = arch_support::sources();
    let mut bad = Vec::new();
    for source in &sources {
        for (line, name) in hand_written_url_fields_printed_raw(source) {
            if URL_FIELD_ALLOWED
                .iter()
                .any(|(p, n)| *p == source.path && *n == name)
            {
                continue;
            }
            bad.push(format!(
                "{}:{line}: a hand-written Debug prints `{name}` raw; build its value as \
                 crate::util::debug_redact::Url(..) or OptionUrl(..), whole",
                source.path
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    for (path, name) in URL_FIELD_ALLOWED {
        assert!(
            sources.iter().any(|s| s.path == *path
                && hand_written_url_fields_printed_raw(s)
                    .iter()
                    .any(|(_, n)| n == name)),
            "stale allowance: {path} {name}"
        );
    }
    for (path, name) in URL_FIELD_READ {
        assert!(
            sources.iter().any(|s| s.path == *path
                && hand_written_url_fields(s)
                    .iter()
                    .any(|f| f.name == *name && f.routed)),
            "not read as a routed URL field: {path} {name}"
        );
    }
}

/// A planted file: `prelude` (its `use` lines and items), then a hand-written
/// `Debug` of `T` whose builder chain is `chain`.
fn planted(prelude: &str, chain: &str) -> Source {
    Source {
        path: "planted.rs".to_owned(),
        text: format!(
            "{prelude}\nimpl std::fmt::Debug for T {{\n    \
             fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{\n        \
             f.debug_struct(\"T\"){chain}\n    }}\n}}\n"
        ),
    }
}

/// The names of the URL fields `source` prints raw, in order.
fn raw_names(source: &Source) -> Vec<String> {
    hand_written_url_fields_printed_raw(source)
        .into_iter()
        .map(|(_, name)| name)
        .collect()
}

/// The second machine on planted bodies: a URL field printed raw is caught at
/// every spelling, and one routed through `debug_redact` is not; a field of
/// no URL name passes.
#[test]
fn the_hand_written_url_rule_catches_a_raw_field_and_passes_a_redacted_one_1624() {
    let raw = planted(
        "",
        ".field(\"base_url\", &self.base_url)\
         .field(\"base_url_override\", &self.base_url_override)\
         .field(\"endpoint_uri\", &self.endpoint_uri).finish()",
    );
    assert_eq!(
        raw_names(&raw),
        ["base_url", "base_url_override", "endpoint_uri"]
    );

    let redacted = planted(
        "use crate::util::debug_redact::OptionUrl;",
        ".field(\"base_url\", &crate::util::debug_redact::Url(&self.base_url))\
         .field(\"base_url_override\", &OptionUrl(&self.base_url_override))\
         .field(\"timeout_ms\", &self.timeout_ms).finish()",
    );
    assert_eq!(raw_names(&redacted), [] as [std::string::String; 0]);
    assert_eq!(hand_written_url_fields(&redacted).len(), 2);

    let no_url = planted("", ".field(\"network\", &self.network).finish()");
    assert!(hand_written_url_fields(&no_url).is_empty());
}

/// The hand-written rule on the content and host class: a `host`, a
/// `ciphertext`, a `plaintext` or a `decrypted_fields` printed raw is caught,
/// and one routed through its redacting wrapper (`Url` for the host, `Bytes`
/// for a payload, `RedactedMap`/`OptionRedactedMap` for the decrypted fields)
/// is not; a field of none of these shapes passes.
#[test]
fn the_hand_written_rule_catches_a_raw_host_or_content_field_1669() {
    let raw = planted(
        "",
        ".field(\"host\", &self.host)\
         .field(\"ciphertext\", &self.ciphertext)\
         .field(\"plaintext\", &self.plaintext)\
         .field(\"decrypted_fields\", &self.decrypted_fields).finish()",
    );
    assert_eq!(
        raw_names(&raw),
        ["host", "ciphertext", "plaintext", "decrypted_fields"]
    );

    let redacted = planted(
        "",
        ".field(\"host\", &crate::util::debug_redact::Url(&self.host))\
         .field(\"ciphertext\", &crate::util::debug_redact::Bytes(&self.ciphertext))\
         .field(\"plaintext\", &crate::util::debug_redact::OptBytes(&self.plaintext))\
         .field(\"decrypted_fields\", &crate::util::debug_redact::RedactedMap(&self.decrypted_fields))\
         .field(\"valid\", &self.valid).finish()",
    );
    assert_eq!(raw_names(&redacted), [] as [std::string::String; 0]);
    assert_eq!(hand_written_url_fields(&redacted).len(), 4);

    // An optional decrypted-fields map routes through `OptionRedactedMap`.
    let optional = planted(
        "",
        ".field(\"decrypted_fields\", &crate::util::debug_redact::OptionRedactedMap(&self.decrypted_fields)).finish()",
    );
    assert_eq!(raw_names(&optional), [] as [std::string::String; 0]);
    assert_eq!(hand_written_url_fields(&optional).len(), 1);

    // `data` outside the key_args! marker, and a name that says nothing, pass.
    let not_content = planted(
        "",
        ".field(\"data\", &self.data).field(\"count\", &self.hosts.len()).finish()",
    );
    assert!(hand_written_url_fields(&not_content).is_empty());
}

/// A redacting name beside a raw URL is no route (#1624): each planted file
/// below names `Url`, `OptionUrl` or `debug_redact` and is refused. Most
/// print the URL raw (another crate's `Url`, a wrapper taken apart, the raw
/// text beside a wrapper); three are a wrapper in a form the rule does not
/// take (renamed, under the other's name, by a glob), refused so that the
/// name stands written. A bare wrapper name the file declares is refused
/// under each item keyword of `DECLARING`, a keyword with no plant failing.
/// The wrappers as the sources write them pass.
#[test]
fn a_redacting_name_beside_a_raw_url_is_no_route_1624() {
    const BOTH: &str = "use crate::util::debug_redact::{OptionUrl, Url};";
    let raw: &[(&str, &str, &str)] = &[
        (
            "another crate's `Url`, by its path",
            "",
            "&url::Url::parse(&self.base_url)",
        ),
        (
            "another crate's `Url`, imported",
            "use url::Url;",
            "&Url(&self.base_url)",
        ),
        ("a bare `Url` no `use` binds", "", "&Url(&self.base_url)"),
        (
            "a bare `Url` two `use`s bind",
            "use crate::util::debug_redact::Url;\nfn other() { use url::Url; }",
            "&Url(&self.base_url)",
        ),
        (
            "a bare `Url` the file declares",
            "use crate::util::debug_redact::Url;\nmod inner { pub struct Url(pub String); }",
            "&Url(&self.base_url)",
        ),
        (
            "another item under the wrapper's name",
            "use crate::util::debug_redact::OptionUrl as Url;",
            "&Url(&self.base_url)",
        ),
        (
            "the wrapper under another name",
            "use crate::util::debug_redact::Url as Redacted;",
            "&Redacted(&self.base_url)",
        ),
        (
            "a glob of the module",
            "use crate::util::debug_redact::*;",
            "&Url(&self.base_url)",
        ),
        (
            "a module of the same name elsewhere",
            "",
            "&other::util::debug_redact::Url(&self.base_url)",
        ),
        (
            "the wrapper taken apart",
            "",
            "&crate::util::debug_redact::Url(&self.base_url).0",
        ),
        (
            "the raw text beside a wrapper",
            BOTH,
            "&(&self.base_url, OptionUrl(&None))",
        ),
        (
            "a function named as the module",
            "",
            "&debug_redact(&self.base_url)",
        ),
        (
            "a method on the wrapper's result",
            BOTH,
            "&Url(&self.base_url).to_owned()",
        ),
        (
            "another item of the module",
            "",
            "&crate::util::debug_redact::HeaderList(&self.base_url)",
        ),
    ];
    for (what, prelude, value) in raw {
        let source = planted(prelude, &format!(".field(\"base_url\", {value}).finish()"));
        assert_eq!(raw_names(&source), ["base_url"], "not caught: {what}");
    }
    // An item of the wrapper's name under each keyword of `DECLARING`.
    let declared: &[(&str, &str)] = &[
        ("struct", "pub struct Url(pub String);"),
        ("enum", "pub enum Url { One }"),
        ("union", "pub union Url { one: u8 }"),
        ("type", "pub type Url = String;"),
        ("fn", "pub fn Url(text: &str) -> &str { text }"),
        ("trait", "pub trait Url {}"),
        ("const", "pub const Url: u8 = 0;"),
        ("static", "pub static Url: u8 = 0;"),
        ("mod", "pub mod Url {}"),
    ];
    for (_, item) in declared {
        let prelude = format!("use crate::util::debug_redact::Url;\nmod inner {{ {item} }}");
        let source = planted(
            &prelude,
            ".field(\"base_url\", &Url(&self.base_url)).finish()",
        );
        assert_eq!(raw_names(&source), ["base_url"], "not caught: {item}");
    }
    for keyword in DECLARING {
        assert!(
            declared.iter().any(|(k, _)| k == keyword),
            "no plant declares by `{keyword}`"
        );
    }
    let routed: &[(&str, &str)] = &[
        ("", "&crate::util::debug_redact::Url(&self.base_url)"),
        ("", "&crate::util::debug_redact::OptionUrl(&self.base_url)"),
        (BOTH, "&Url(&self.base_url)"),
        (BOTH, "&OptionUrl(&self.base_url)"),
        (
            "use crate::util::debug_redact::Url;",
            "&Url(&self.base_url)",
        ),
        (
            "fn other() { use crate::util::debug_redact::Url; }",
            "&&Url(self.base_url.as_str())",
        ),
        ("", "\n&crate::util::debug_redact::Url(&self.base_url),\n"),
    ];
    for (prelude, value) in routed {
        let source = planted(prelude, &format!(".field(\"base_url\", {value}).finish()"));
        assert!(raw_names(&source).is_empty(), "refused: {prelude} {value}");
        assert_eq!(hand_written_url_fields(&source).len(), 1, "unread: {value}");
    }
}

/// The names the rule reads as a URL's (#1624): a URL word at any place of
/// the name, each of the four shapes the suffix reading missed planted raw,
/// and a URL printed under a name that says nothing, read by its value.
#[test]
fn the_url_name_rule_reads_a_url_word_at_any_place_of_a_name_1624() {
    for name in [
        "url",
        "uri",
        "urls",
        "uris",
        "url_override",
        "uri_template",
        "base_url",
        "redirect_uri",
        "mirror_urls",
        "mirror_uris",
        "base_url_override",
        "base_uri_override",
        "URL",
        "Base_Url",
    ] {
        assert!(is_url_field(name), "{name}");
        let source = planted("", &format!(".field(\"{name}\", &self.{name}).finish()"));
        assert_eq!(raw_names(&source), [name], "not caught: {name}");
    }
    for name in [
        "urlish",
        "curl",
        "security_level",
        "network",
        "urn",
        "uri2",
        "",
    ] {
        assert!(!is_url_field(name), "{name}");
        let source = planted("", &format!(".field(\"{name}\", &self.{name}).finish()"));
        assert!(hand_written_url_fields(&source).is_empty(), "read: {name}");
    }
    // A URL under another name: the value names the URL field.
    let renamed = planted(
        "",
        ".field(\"endpoint\", &self.base_url)\
         .field(\"mirrors\", &self.inner.mirror_urls.len())\
         .field(\"label\", &\"base_url\").finish()",
    );
    assert_eq!(raw_names(&renamed), ["endpoint", "mirrors"]);
}

/// Every shape of a `.field("<name>", <value>)` the rule reads (#1624): a
/// call over several lines, a chain closed by `finish_non_exhaustive`, an
/// impl under `cfg_attr` and under a feature's `cfg`, a raw string for the
/// name; each caught raw and passed routed. An impl under `cfg(test)` is not
/// read, as no rule of this scanner reads one.
#[test]
fn the_hand_written_url_rule_reads_every_shape_of_a_field_call_1624() {
    let multiline = ".field(\n            \"base_url\",\n            &self.base_url,\n        )\n        .finish()";
    let non_exhaustive = ".field(\"base_url\", &self.base_url).finish_non_exhaustive()";
    let raw_string =
        ".field(r\"base_url\", &self.base_url).field(r#\"policy_url\"#, &self.policy_url).finish()";
    assert_eq!(raw_names(&planted("", multiline)), ["base_url"]);
    assert_eq!(raw_names(&planted("", non_exhaustive)), ["base_url"]);
    assert_eq!(
        raw_names(&planted("", raw_string)),
        ["base_url", "policy_url"]
    );
    for attribute in [
        "#[cfg_attr(feature = \"x\", allow(dead_code))]",
        "#[cfg_attr(\n    not(feature = \"x\"),\n    allow(dead_code)\n)]",
        "#[cfg(feature = \"http\")]",
        "#[cfg(not(target_arch = \"wasm32\"))]",
    ] {
        let source = planted(attribute, non_exhaustive);
        assert_eq!(raw_names(&source), ["base_url"], "not read: {attribute}");
    }
    assert_eq!(
        raw_names(&planted("#[cfg(test)]", non_exhaustive)),
        [] as [std::string::String; 0]
    );

    let routed = ".field(\n            \"base_url\",\n            &crate::util::debug_redact::Url(&self.base_url),\n        )\n        .field(r\"policy_url\", &crate::util::debug_redact::Url(&self.policy_url))\n        .finish_non_exhaustive()";
    let source = planted("#[cfg_attr(feature = \"x\", allow(dead_code))]", routed);
    assert_eq!(raw_names(&source), [] as [std::string::String; 0]);
    assert_eq!(hand_written_url_fields(&source).len(), 2);
}

// The forms the first test cannot read, held out of every hand-written
// `Debug` of a type that holds a URL field.

/// A hand-written `Debug`: the line of its `impl`, the type it is for (`None`
/// when the type is no plain path: a macro's parameter, a tuple) and its
/// body's tokens.
struct DebugImpl<'t, 'a> {
    line: usize,
    type_name: Option<&'a str>,
    body: &'t [Token<'a>],
}

/// The last segment of the path an impl's type opens with, after a
/// reference's `&`, lifetime and `mut` and after `dyn`: `T` of
/// `crate::a::T<'_, W>`. `None` when no path stands there (`$name`).
fn impl_type_name<'a>(ty: &[Token<'a>]) -> Option<&'a str> {
    let mut at = 0;
    while let Some(token) = ty.get(at) {
        match token.text {
            "&" | "mut" | "dyn" => at += 1,
            "'" => at += 2,
            _ => break,
        }
    }
    let mut name = None;
    while let Some(token) = ty.get(at) {
        let identifier = !token.literal
            && !token.text.is_empty()
            && token.text.chars().all(|c| c.is_alphanumeric() || c == '_');
        if !identifier {
            break;
        }
        name = Some(token.text);
        if ty.get(at + 1).is_none_or(|next| next.text != "::") {
            break;
        }
        at += 2;
    }
    name
}

/// Every `impl .. Debug for <type> { .. }` of a file: an `impl` whose header,
/// read to its body's brace, names `Debug` (by any path) right before `for`.
fn hand_written_debug_impls<'t, 'a>(tokens: &'t [Token<'a>]) -> Vec<DebugImpl<'t, 'a>> {
    let mut out = Vec::new();
    for at in 0..tokens.len() {
        if tokens[at].text != "impl" {
            continue;
        }
        let Some(open) = (at + 1..tokens.len()).find(|&k| matches!(tokens[k].text, "{" | ";"))
        else {
            continue;
        };
        if tokens[open].text != "{" {
            continue;
        }
        let header = &tokens[at + 1..open];
        let Some(of) =
            (1..header.len()).find(|&k| header[k].text == "for" && header[k - 1].text == "Debug")
        else {
            continue;
        };
        let end = arch_support::group_end(tokens, open);
        out.push(DebugImpl {
            line: tokens[at].line,
            type_name: impl_type_name(&header[of + 1..]),
            body: &tokens[open + 1..end.saturating_sub(1).max(open + 1)],
        });
    }
    out
}

/// The index of the brace that opens the body of the type declared at
/// `tokens[at - 2]` (`struct`, `enum`), `at` the token after its name: after
/// its generics and a `where` clause. `None` for a unit or a tuple type.
fn type_body(tokens: &[Token<'_>], mut at: usize) -> Option<usize> {
    if tokens.get(at)?.text == "<" {
        let mut depth = 0usize;
        loop {
            match tokens.get(at)?.text {
                "<" => depth += 1,
                // The `>` of `->` closes nothing.
                ">" if tokens[at - 1].text != "-" => depth = depth.saturating_sub(1),
                _ => {}
            }
            at += 1;
            if depth == 0 {
                break;
            }
        }
    }
    match tokens.get(at)?.text {
        "{" => Some(at),
        "where" => (at..tokens.len())
            .find(|&k| matches!(tokens[k].text, "{" | ";"))
            .filter(|&k| tokens[k].text == "{"),
        _ => None,
    }
}

/// The names of the types in `sources` that hold a field that must be
/// redacted: a `struct` or `enum` with a braced body in which a field's name
/// is a URL's, the overlay `host`, or a content field (`must_redact`), at any
/// depth (an enum variant's fields too).
fn types_with_a_url_field(sources: &[Source]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for source in sources {
        let tokens = source.tokens();
        for at in 0..tokens.len() {
            if !matches!(tokens[at].text, "struct" | "enum") {
                continue;
            }
            let (Some(name), Some(open)) = (tokens.get(at + 1), type_body(&tokens, at + 2)) else {
                continue;
            };
            let body = &tokens[open..arch_support::group_end(&tokens, open)];
            let holds = (1..body.len().saturating_sub(1)).any(|k| {
                body[k + 1].text == ":"
                    && matches!(body[k - 1].text, "{" | "," | "pub" | ")")
                    && must_redact(body[k].text)
            });
            if holds {
                out.insert(name.text.to_owned());
            }
        }
    }
    out
}

/// The calls this check reads on the formatter of a held `Debug`, the forms
/// the tree uses for such a type: `<f>.debug_struct("<name>")`, then
/// `.field("<name>", <value>)` any number of times, then `.finish()` or
/// `.finish_non_exhaustive()`, `<f>` the `fmt` parameter's name and each
/// name a string literal `field_name_text` takes. Every other use of the
/// formatter is refused: another method on it or on the chain
/// (`pad_integral`, `field_with`), a turbofish on a call of the chain
/// (`field::<_>`), the formatter handed to a macro (`write!(f, ..)`) or to a
/// function (`show(&self.url, f)`, `self.url.fmt(f)`), or bound to another
/// name. There is no list of refused forms: what is not read is refused.
const READ_OPEN: &str = "debug_struct";
const READ_FIELD: &str = "field";
const READ_ENDS: &[&str] = &["finish", "finish_non_exhaustive"];

/// The name of the formatter parameter of the `fn fmt(&self, <f>: ..)` in a
/// `Debug` impl's body, and the index of that name's token: `None` when the
/// body holds no such `fn` or the parameter is no plain name (`_`, `mut f`,
/// a pattern, a macro's `$f`).
fn formatter_parameter<'a>(body: &[Token<'a>]) -> Option<(&'a str, usize)> {
    let open = (1..body.len()).find(|&k| {
        body[k - 1].text == "fn"
            && body[k].text == "fmt"
            && body.get(k + 1).is_some_and(|t| t.text == "(")
    })? + 1;
    let end = arch_support::group_end(body, open);
    let comma = (open + 1..end).find(|&k| body[k].text == ",")?;
    let name = body.get(comma + 1)?;
    let plain = !name.literal
        && name.text != "_"
        && name.text != "mut"
        && name.text.chars().all(|c| c.is_alphanumeric() || c == '_')
        && !name.text.is_empty();
    (plain && body.get(comma + 2)?.text == ":").then_some((name.text, comma + 1))
}

/// Whether the tokens from `at` are `<f>.debug_struct("<name>")`, any number
/// of `.field("<name>", <value>)`, then `.finish()` or
/// `.finish_non_exhaustive()`: `Err` with the index of the first token that
/// is not.
fn read_chain(body: &[Token<'_>], at: usize) -> Result<(), usize> {
    let text = |k: usize| body.get(k).map_or("", |t| t.text);
    for (k, want) in [(at + 1, "."), (at + 2, READ_OPEN), (at + 3, "(")] {
        if text(k) != want {
            return Err(k);
        }
    }
    if body.get(at + 4).and_then(field_name_text).is_none() {
        return Err(at + 4);
    }
    if text(at + 5) != ")" {
        return Err(at + 5);
    }
    let mut k = at + 6;
    loop {
        if text(k) != "." {
            return Err(k);
        }
        match text(k + 1) {
            READ_FIELD => {
                if text(k + 2) == "::" {
                    return Err(k + 2);
                }
                if named_field(body, k + 1).is_none() {
                    return Err(k + 1);
                }
                k = arch_support::group_end(body, k + 2);
            }
            end if READ_ENDS.contains(&end) => {
                return match (text(k + 2), text(k + 3)) {
                    ("(", ")") => Ok(()),
                    ("(", _) => Err(k + 3),
                    _ => Err(k + 2),
                };
            }
            _ => return Err(k + 1),
        }
    }
}

/// The words of a refusal of the form rule.
const NOT_READ: &str = "a form this check does not read";

/// `(line, form)` of each form in a hand-written `Debug`'s body that this
/// check does not read: a body with no `fmt` whose formatter it can name, and
/// every use of the formatter that does not open a chain `read_chain` reads,
/// the form named by the first token the chain does not take.
fn unread_forms(body: &[Token<'_>]) -> Vec<(usize, String)> {
    let Some((formatter, declared)) = formatter_parameter(body) else {
        let line = body.first().map_or(0, |t| t.line);
        return vec![(
            line,
            format!("{NOT_READ}: a `fmt` with no plain formatter name"),
        )];
    };
    let mut out = Vec::new();
    for (at, token) in body.iter().enumerate() {
        if at == declared || token.literal || token.text != formatter {
            continue;
        }
        if let Err(k) = read_chain(body, at) {
            let what = match body.get(k) {
                _ if k == at + 1 => "the formatter handed on".to_owned(),
                Some(t) => format!("`{}`", t.text),
                None => "the end of the body".to_owned(),
            };
            let line = body.get(k).map_or(token.line, |t| t.line);
            out.push((line, format!("{NOT_READ}: {what}")));
        }
    }
    out
}

/// The refusals of the form rule over `sources` once `allowed` is applied,
/// and each entry of `allowed` whose count is not the tree's.
fn form_findings(sources: &[Source], allowed: &[(&str, &str, usize, &str)]) -> Vec<String> {
    let holders = types_with_a_url_field(sources);
    let mut bad = Vec::new();
    let mut counts = std::collections::BTreeMap::<(String, String), usize>::new();
    let mut found = Vec::new();
    for source in sources {
        for (line, name, form) in unread_forms_in_url_holders(source, &holders) {
            *counts
                .entry((source.path.clone(), name.clone()))
                .or_default() += 1;
            found.push((source.path.clone(), line, name, form));
        }
    }
    for (path, line, name, form) in found {
        if allowed.iter().any(|(p, n, _, _)| *p == path && *n == name) {
            continue;
        }
        bad.push(format!(
            "{path}:{line}: the hand-written Debug of `{name}`, a type that holds a URL field, \
             uses {form}; print through `debug_struct(\"<name>\")`, `.field(\"<name>\", <value>)` \
             and `.finish()` or `.finish_non_exhaustive()`, or enter it in `FORM_ALLOWED` with its \
             reason"
        ));
    }
    for (path, name, count, _) in allowed {
        let have = counts
            .get(&((*path).to_owned(), (*name).to_owned()))
            .copied()
            .unwrap_or(0);
        if have != *count {
            bad.push(format!(
                "stale allowance: {path} {name} names {count} forms, the tree has {have}"
            ));
        }
    }
    bad
}

/// `(line, type, form)` of each unread form in the hand-written `Debug` of a
/// type of `holders`, or of a type no plain path names (a macro's parameter:
/// what it holds is not known here, so it is held as a holder).
fn unread_forms_in_url_holders(
    source: &Source,
    holders: &BTreeSet<String>,
) -> Vec<(usize, String, String)> {
    let tokens = source.tokens();
    let mut out = Vec::new();
    for found in hand_written_debug_impls(&tokens) {
        if found.type_name.is_some_and(|name| !holders.contains(name)) {
            continue;
        }
        let name = found.type_name.unwrap_or("<no plain path>");
        for (line, form) in unread_forms(found.body) {
            out.push((line, name.to_owned(), form));
        }
    }
    out
}

/// The names of the types whose hand-written `Debug` in `source` the form
/// rule holds: the types of `holders`.
fn held_debug_impls(source: &Source, holders: &BTreeSet<String>) -> Vec<(usize, String)> {
    hand_written_debug_impls(&source.tokens())
        .into_iter()
        .filter_map(|found| Some((found.line, found.type_name?.to_owned())))
        .filter(|(_, name)| holders.contains(name))
        .collect()
}

/// `(path, type, count, reason)`: a hand-written `Debug` the form rule holds
/// that uses a form the rule cannot read, reviewed. An entry whose count is
/// not the count the tree has is refused as stale. One today: the `key_args!`
/// macro's `impl Debug for $name` (a type a macro's parameter names, read as
/// `<no plain path>`) names each field by `::core::stringify!($field)`, which
/// the field rule cannot read; every content field a `key_args!` struct
/// carries is marked `redact`
/// (`every_key_args_content_field_is_marked_redact_1669`), so its value is
/// printed through `debug_redact` and never its bytes.
const FORM_ALLOWED: &[(&str, &str, usize, &str)] = &[(
    "src/wallet/key_args.rs",
    "<no plain path>",
    1,
    "the key_args! macro names each field by stringify!; every content field is marked redact",
)];

#[test]
fn a_hand_written_debug_of_a_url_holding_type_uses_no_form_the_rule_cannot_read_1624() {
    let sources = arch_support::sources();
    let holders = types_with_a_url_field(&sources);
    let bad = form_findings(&sources, FORM_ALLOWED);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    let held: BTreeSet<String> = sources
        .iter()
        .flat_map(|source| held_debug_impls(source, &holders))
        .map(|h| h.1)
        .collect();
    // The readers are not blind: the types whose `Debug` this class changed are
    // among those held (a URL, a host and a content holder).
    for name in [
        "SimplifiedFetchTransport",
        "WhatsOnChainTracker",
        "HostResponse",
        "HostReputationEntry",
        "RankChangeEvent",
        "EncryptResult",
        "DecryptResult",
        "IdentityCertificate",
        "VerifiableCertificate",
    ] {
        assert!(held.contains(name), "not held: {name} (held: {held:?})");
    }
}

/// A planted file for the form rule: a type `T` with the field `field`, then
/// a hand-written `Debug` of it whose `fmt` body is `body`.
fn planted_type(field: &str, body: &str) -> Source {
    Source {
        path: "planted.rs".to_owned(),
        text: format!(
            "pub struct T {{\n    pub network: u8,\n    pub(crate) {field}: String,\n}}\n\
             impl std::fmt::Debug for T {{\n    \
             fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{\n        \
             {body}\n    }}\n}}\n"
        ),
    }
}

/// The forms `source` is refused for, in order, its own types the holders.
fn refused_forms(source: &Source) -> Vec<String> {
    let holders = types_with_a_url_field(std::slice::from_ref(source));
    unread_forms_in_url_holders(source, &holders)
        .into_iter()
        .map(|(_, _, form)| form)
        .collect()
}

/// The form rule on planted bodies (#1624): every use of the formatter that
/// is not the chain this check reads is refused in the `Debug` of a type that
/// holds a URL field, each refusal planted: a method it does not read on the
/// formatter or on the chain, a turbofish, a name that is no plain string
/// literal, the formatter handed to a macro, a function, a closure or a
/// `let`, a `fmt` whose formatter has no plain name. The chain it reads, with
/// code beside it, passes, and a type with no URL field is not held.
#[test]
fn the_form_rule_refuses_each_form_the_url_rule_cannot_read_1624() {
    const HANDED: &str = "a form this check does not read: the formatter handed on";
    let not_read = |token: &str| format!("{NOT_READ}: `{token}`");
    let forms: &[(&str, &[&str])] = &[
        ("write!(f, \"T({})\", self.base_url)", &[HANDED]),
        ("writeln!(f, \"T({})\", self.base_url)", &[HANDED]),
        // A macro in its other two delimiters.
        ("write![f, \"T({})\", self.base_url]", &[HANDED]),
        ("writeln! { f, \"T({})\", self.base_url }", &[HANDED]),
        (
            "f.write_fmt(format_args!(\"T({})\", self.base_url))",
            &["write_fmt"],
        ),
        (
            "f.write_str(&format!(\"T({})\", self.base_url))",
            &["write_str"],
        ),
        (
            "f.debug_map().entry(&\"base_url\", &self.base_url).finish()",
            &["debug_map"],
        ),
        (
            "f.debug_list().entry(&self.base_url).finish()",
            &["debug_list"],
        ),
        (
            "f.debug_set().entry(&self.base_url).finish()",
            &["debug_set"],
        ),
        (
            "f.debug_tuple(\"T\").field(&self.base_url).finish()",
            &["debug_tuple"],
        ),
        (
            "f.debug_struct(\"T\").field_with(\"base_url\", |f| f.write_str(&self.base_url)).finish()",
            &["field_with", HANDED, "write_str"],
        ),
        (
            "f.debug_struct(\"T\").field_with(\"base_url\", |f| show(&self.base_url, f)).finish()",
            &["field_with", HANDED, HANDED],
        ),
        (
            "self.base_url.chars().try_for_each(|c| f.write_char(c))",
            &["write_char"],
        ),
        ("f.pad(&self.base_url)", &["pad"]),
        // Another of the formatter's own writers.
        (
            "f.pad_integral(true, \"\", &self.base_url)",
            &["pad_integral"],
        ),
        ("self.base_url.fmt(f)", &[HANDED]),
        ("std::fmt::Debug::fmt(&self.base_url, f)", &[HANDED]),
        // A function of any name handed the formatter.
        ("show(&self.base_url, f)", &[HANDED]),
        ("let g = f;\n        g.write_str(&self.base_url)", &[HANDED]),
        // A turbofish on a call of the chain.
        (
            "f.debug_struct(\"T\").field::<_>(\"base_url\", &self.base_url).finish()",
            &["::"],
        ),
        (
            "f.debug_struct::<>(\"T\").field(\"base_url\", &self.base_url).finish()",
            &["::"],
        ),
        // What follows the chain's end is no call on the formatter or its
        // builder (a `Result`'s method) and passes.
        (
            "f.debug_struct(\"T\").field(\"base_url\", &self.base_url).finish().map(|()| ())",
            &[],
        ),
        // A method the chain does not read, on the builder and at its end.
        (
            "f.debug_struct(\"T\").entry(&self.base_url).finish()",
            &["entry"],
        ),
        (
            "f.debug_struct(\"T\").field(\"base_url\", &self.base_url).finish_with(1)",
            &["finish_with"],
        ),
        (
            "f.debug_struct(\"T\").field(\"base_url\", &self.base_url).finish(1)",
            &["1"],
        ),
        // The builder bound to a name, the chain broken.
        (
            "let mut s = f.debug_struct(\"T\");\n        s.field(\"base_url\", &self.base_url);\n        s.finish()",
            &[";"],
        ),
        // A name that is no plain string literal.
        (
            "f.debug_struct(\"T\").field(NAME, &self.base_url).finish()",
            &["field"],
        ),
        (
            "f.debug_struct(\"T\").field(stringify!(base_url), &self.base_url).finish()",
            &["field"],
        ),
        (
            "f.debug_struct(\"T\").field(\"base\\x5furl\", &self.base_url).finish()",
            &["field"],
        ),
        (
            "f.debug_struct(NAME).field(\"base_url\", &self.base_url).finish()",
            &["NAME"],
        ),
        (
            "f.debug_struct(\"T\").r#field(\"base_url\", &self.base_url).finish()",
            &["r"],
        ),
    ];
    for (body, refused) in forms {
        let refused: Vec<String> = refused
            .iter()
            .map(|r| {
                if r.starts_with(NOT_READ) {
                    (*r).to_owned()
                } else {
                    not_read(r)
                }
            })
            .collect();
        for field in ["base_url", "urls", "url_override"] {
            let body = body.replace("base_url", field);
            let source = planted_type(field, &body);
            assert_eq!(refused_forms(&source), refused, "{body}");
        }
    }
    // A `fmt` whose formatter has no plain name.
    for parameter in ["_", "mut f", "(f)"] {
        let mut source = planted_type("base_url", "Ok(())");
        source.text = source
            .text
            .replace("&self, f:", &format!("&self, {parameter}:"));
        assert!(source.text.contains(parameter), "not planted: {parameter}");
        assert_eq!(
            refused_forms(&source),
            [format!("{NOT_READ}: a `fmt` with no plain formatter name")],
            "{parameter}"
        );
    }

    // A field name given by a macro's parameter, the type named by one too.
    let by_macro = Source {
        path: "planted.rs".to_owned(),
        text: "macro_rules! debug_of {\n    ($ty:ident, $name:expr, $field:ident) => {\n        \
               impl std::fmt::Debug for $ty {\n            \
               fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n                \
               f.debug_struct(stringify!($ty)).field($name, &self.$field).finish()\n            \
               }\n        }\n    };\n}\n"
            .to_owned(),
    };
    assert_eq!(
        refused_forms(&by_macro),
        [format!("{NOT_READ}: `stringify`")]
    );

    // The builder the URL rule reads, with code beside it, passes; so does a
    // type with no URL field, whatever its form, since it is not held.
    let builder = planted_type(
        "base_url",
        "let shown = !self.base_url.is_empty();\n        \
         f.debug_struct(\"T\")\n            \
         .field(\"network\", &self.network)\n            \
         .field(\"base_url\", &crate::util::debug_redact::Url(&self.base_url))\n            \
         .field(\"shown\", &shown)\n            \
         .finish_non_exhaustive()",
    );
    assert_eq!(refused_forms(&builder), [] as [std::string::String; 0]);
    assert_eq!(
        held_debug_impls(
            &builder,
            &types_with_a_url_field(std::slice::from_ref(&builder))
        ),
        [(5, "T".to_owned())]
    );
    let no_url = planted_type("label", "write!(f, \"T({})\", self.label)");
    assert_eq!(refused_forms(&no_url), [] as [std::string::String; 0]);

    // The impl's type is read by its name behind a reference, a lifetime,
    // `mut`, `dyn` and a path with generics: held when it holds a URL field,
    // not held when it holds none.
    for ty in ["&T", "&'a mut T", "dyn T", "crate::planted::T<'_, W>"] {
        let handed = [format!("{NOT_READ}: the formatter handed on")];
        for (field, refused) in [("base_url", &handed[..]), ("label", &[][..])] {
            let body = format!("write!(f, \"T({{}})\", self.{field})");
            let mut source = planted_type(field, &body);
            source.text = source
                .text
                .replace("Debug for T {", &format!("Debug for {ty} {{"));
            assert!(source.text.contains(ty), "not planted: {ty}");
            assert_eq!(refused_forms(&source), refused, "{ty} with `{field}`");
        }
    }

    // The types the rule reads as holding a URL field: a named field at any
    // visibility, behind generics and a `where` clause, in an enum's variant.
    let types = Source {
        path: "planted.rs".to_owned(),
        text: "pub struct A { pub base_url: String }\n\
               struct B<F: Fn(u8) -> u8> where F: Send { f: F, pub(crate) urls: Vec<String> }\n\
               enum C { One, Two { uri_template: String } }\n\
               struct D { label: String, security_level: u8 }\n\
               struct E(String);\nstruct F;\n\
               struct G { label: String, mirror_uris: Vec<String> }\n"
            .to_owned(),
    };
    let found: Vec<String> = types_with_a_url_field(std::slice::from_ref(&types))
        .into_iter()
        .collect();
    assert_eq!(found, ["A", "B", "C", "G"]);
}

/// The files the wrapper-name rule holds: each file of `sources` with a
/// hand-written `Debug` of a type that holds a URL field, or with a
/// `.field(..)` the URL rule reads as a URL's.
fn files_with_a_url_debug(sources: &[Source]) -> Vec<&Source> {
    let holders = types_with_a_url_field(sources);
    sources
        .iter()
        .filter(|source| {
            !held_debug_impls(source, &holders).is_empty()
                || !hand_written_url_fields(source).is_empty()
        })
        .collect()
}

#[test]
fn a_file_with_a_url_debug_binds_the_wrapper_names_only_in_the_forms_read_1624() {
    let sources = arch_support::sources();
    let held = files_with_a_url_debug(&sources);
    let mut bad = Vec::new();
    for source in &held {
        for (line, form) in unread_wrapper_names(&source.tokens()) {
            bad.push(format!(
                "{}:{line}: {form}; a file with a hand-written Debug of a URL writes \
                 `Url` and `OptionUrl` only as a `use crate::util::debug_redact::..` with no \
                 `as`, by the full path, or as a bare call, and holds no glob import",
                source.path
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    // The reader is not blind: each form the tree uses is among the files held.
    for path in [
        "src/auth/transports/http.rs",
        "src/transaction/chain_trackers/whatsonchain.rs",
        "src/transaction/credential_debug.rs",
        "src/storage/types.rs",
        "src/wallet/url_debug.rs",
    ] {
        assert!(held.iter().any(|s| s.path == path), "not held: {path}");
    }
}

/// The wrapper-name rule on planted files (#1624): each binding of `Url` or
/// `OptionUrl` the check does not read is refused, whether or not it is in
/// scope at the call (a glob import in any scope, of the module or of one
/// that defines `Url`; a `let` inside the impl and outside it; an item of
/// each keyword; a `use` of another path or with `as`; a macro definition; a
/// generic parameter; a function's parameter), and the forms the tree uses
/// pass.
#[test]
fn the_wrapper_name_rule_refuses_each_binding_it_does_not_read_1624() {
    const BOTH: &str = "use crate::util::debug_redact::{OptionUrl, Url};";
    let refused: &[(&str, &str)] = &[
        ("a glob of the module", "use crate::util::debug_redact::*;"),
        (
            "a glob of a module that defines `Url`",
            "mod m { pub struct Url(pub String); }\nuse m::*;",
        ),
        ("a glob of another module", "use std::fmt::*;"),
        (
            "a glob inside a `fn`",
            "fn g() { use crate::util::debug_redact::*; }",
        ),
        ("a `let` outside the impl", "fn g() { let Url = 1; }"),
        ("a `fn`", "fn Url(text: &str) -> &str { text }"),
        ("a `type`", "type Url = String;"),
        ("a `struct`", "struct Url(String);"),
        ("an `enum`", "enum Url { One }"),
        ("a `union`", "union Url { one: u8 }"),
        ("a `trait`", "trait Url {}"),
        ("a `const`", "const Url: u8 = 0;"),
        ("a `static`", "static Url: u8 = 0;"),
        ("a `mod`", "mod Url {}"),
        ("a `use` of another path", "use url::Url;"),
        (
            "a `use` with `as`",
            "use crate::util::debug_redact::OptionUrl as Url;",
        ),
        (
            "the wrapper renamed",
            "use crate::util::debug_redact::Url as Redacted;",
        ),
        (
            "the wrapper renamed to itself",
            "use crate::util::debug_redact::Url as Url;",
        ),
        ("a macro definition", "macro_rules! Url { () => {}; }"),
        ("a generic parameter", "fn g<Url>() {}"),
        ("a second generic parameter", "fn g<T, Url: Copy>() {}"),
        ("a function's parameter", "fn g(n: u8, Url: u8) {}"),
        (
            "`OptionUrl` bound by a `let`",
            "fn g() { let OptionUrl = 1; }",
        ),
        ("a raw name bound through `as`", "use raw::id as r#Url;"),
        (
            "a path ending in the name imported through `{self}`",
            "use crate::raw::Url::{self};",
        ),
    ];
    for (what, prelude) in refused {
        for chain in [
            ".field(\"base_url\", &crate::util::debug_redact::Url(&self.base_url)).finish()",
            ".field(\"base_url\", &Url(&self.base_url)).finish()",
        ] {
            let source = planted(&format!("{BOTH}\n{prelude}"), chain);
            assert!(
                !unread_wrapper_names(&source.tokens()).is_empty(),
                "not refused: {what} with {chain}"
            );
        }
    }
    // A `let` inside the impl, before the chain.
    let inside = planted_type(
        "base_url",
        "let Url = 1;\n        f.debug_struct(\"T\").field(\"base_url\", &crate::util::debug_redact::Url(&self.base_url)).finish()",
    );
    assert_eq!(
        unread_wrapper_names(&inside.tokens()),
        [(7, format!("{NOT_READ}: `Url`"))]
    );
    // The forms the tree uses pass.
    let passed: &[(&str, &str)] = &[
        (
            BOTH,
            ".field(\"base_url\", &Url(&self.base_url)).field(\"o\", &OptionUrl(&self.o)).finish()",
        ),
        (
            "use crate::util::debug_redact::OptionUrl;",
            ".field(\"base_url\", &OptionUrl(&self.base_url)).finish()",
        ),
        (
            "",
            ".field(\"base_url\", &crate::util::debug_redact::Url(&self.base_url)).finish()",
        ),
        (
            "fn g() { use crate::util::debug_redact::Url; }",
            ".field(\"base_url\", &crate::util::debug_redact::OptionUrl(&self.base_url)).finish()",
        ),
    ];
    for (prelude, chain) in passed {
        let source = planted(prelude, chain);
        assert!(
            unread_wrapper_names(&source.tokens()).is_empty(),
            "refused: {prelude} {chain}"
        );
    }
    let inner_use = planted_type(
        "base_url",
        "use crate::util::debug_redact::Url;\n        f.debug_struct(\"T\").field(\"base_url\", &Url(&self.base_url)).finish()",
    );
    assert_eq!(
        unread_wrapper_names(&inner_use.tokens()),
        [] as [(usize, std::string::String); 0]
    );
}

/// The form rule's allowance table (#1624): an entry silences the forms of
/// its type and holds them to its count; a count that is not the tree's is
/// refused as stale, above and below.
#[test]
fn the_form_rule_allowance_holds_its_count_1624() {
    let source = planted_type("base_url", "f.pad(&self.base_url)");
    let sources = [source];
    assert_eq!(form_findings(&sources, &[]).len(), 1);
    assert_eq!(
        form_findings(&sources, &[("planted.rs", "T", 1, "reviewed")]),
        [] as [std::string::String; 0]
    );
    for count in [0, 2] {
        let found = form_findings(&sources, &[("planted.rs", "T", count, "reviewed")]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].starts_with("stale allowance"), "{found:?}");
    }
    let stale = form_findings(&sources, &[("planted.rs", "Other", 1, "reviewed")]);
    assert_eq!(stale.len(), 2, "{stale:?}");
}

// What the readers above cannot follow, refused where it stands (#1624): a
// raw identifier, which they read as the name `r`, and the header of a type
// or of a `Debug` impl whose body their scan does not reach.

/// Whether a token's text is an identifier: letters, digits and `_`, not
/// opening with a digit.
fn is_identifier(text: &str) -> bool {
    text.chars().next().is_some_and(|c| !c.is_ascii_digit())
        && text.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// `(line, form)` of each raw identifier of a file (`r#Url`, `r#T`,
/// `r#base_url`): the readers above take `r#Url` for a name `r`, `r#T` for a
/// type `r` and `r#base_url: String` for no field at all, so none is read.
fn raw_identifiers(tokens: &[Token<'_>]) -> Vec<(usize, String)> {
    tokens
        .windows(3)
        .filter(|w| {
            !w[0].literal
                && w[0].text == "r"
                && w[1].text == "#"
                && !w[2].literal
                && w[2].line == w[0].line
                && is_identifier(w[2].text)
        })
        .map(|w| {
            (
                w[0].line,
                format!("{NOT_READ}: the raw identifier `r#{}`", w[2].text),
            )
        })
        .collect()
}

/// `(line, form)` of each header the readers cannot follow: the header of an
/// `impl` that names `Debug` right before `for`, or of a braced `struct` or
/// `enum`, that holds a `[`, a `;` or a `{` between its keyword and its
/// body's brace (an array type, a const expression in its generics or its
/// `where` clause), where `hand_written_debug_impls` and `type_body` stop
/// and skip the type. The body's brace is the first `{` outside every `<..>`,
/// `(..)` and `[..]`; a tuple type (its `(` before any `where`) and a unit
/// type have none.
fn unfollowed_headers(tokens: &[Token<'_>]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for at in 0..tokens.len() {
        let keyword = tokens[at].text;
        if tokens[at].literal || !matches!(keyword, "impl" | "struct" | "enum") {
            continue;
        }
        let start = if keyword == "impl" { at + 1 } else { at + 2 };
        let (mut angle, mut nest, mut after_where) = (0usize, 0usize, false);
        let mut body = None;
        let mut k = start;
        while let Some(token) = tokens.get(k) {
            let outside = angle == 0 && nest == 0;
            match token.text {
                _ if token.literal => {}
                "<" => angle += 1,
                // The `>` of `->` closes nothing.
                ">" if tokens[k - 1].text != "-" => angle = angle.saturating_sub(1),
                "(" if outside && !after_where && keyword != "impl" => break,
                "(" | "[" => nest += 1,
                ")" | "]" => nest = nest.saturating_sub(1),
                "where" => after_where = true,
                "{" if outside => {
                    body = Some(k);
                    break;
                }
                ";" if outside => break,
                _ => {}
            }
            k += 1;
        }
        let Some(body) = body else {
            continue;
        };
        let header = tokens.get(start..body).unwrap_or_default();
        let held = keyword != "impl"
            || (1..header.len()).any(|k| header[k].text == "for" && header[k - 1].text == "Debug");
        if held
            && header
                .iter()
                .any(|t| !t.literal && matches!(t.text, "[" | ";" | "{"))
        {
            out.push((
                tokens[at].line,
                format!("{NOT_READ}: a `{keyword}` header holding `[`, `;` or `{{`"),
            ));
        }
    }
    out
}

#[test]
fn no_source_writes_a_raw_identifier_or_a_header_the_readers_cannot_follow_1624() {
    let mut bad = Vec::new();
    for source in &arch_support::sources() {
        let tokens = source.tokens();
        for (line, form) in raw_identifiers(&tokens)
            .into_iter()
            .chain(unfollowed_headers(&tokens))
        {
            bad.push(format!(
                "{}:{line}: {form}; the Debug readers of this file would skip it",
                source.path
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// The two refusals above on planted files (#1624): each raw identifier and
/// each header the readers cannot follow is refused, and the headers the
/// tree writes pass.
#[test]
fn the_readers_refuse_a_raw_identifier_and_a_header_they_cannot_follow_1624() {
    const FMT: &str = "fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result \
                       { f.debug_struct(\"T\").finish() }";
    let planted_text = |text: String| Source {
        path: "planted.rs".to_owned(),
        text,
    };
    let raw = [
        "use raw::id as r#Url;".to_owned(),
        format!("impl std::fmt::Debug for r#T {{\n    {FMT}\n}}"),
        "pub struct T {\n    r#base_url: String,\n}".to_owned(),
    ];
    for text in raw {
        let source = planted_text(text);
        assert_eq!(
            raw_identifiers(&source.tokens()).len(),
            1,
            "not refused: {}",
            source.text
        );
    }
    let headers = [
        format!("impl std::fmt::Debug for T<[u8; 32]> {{\n    {FMT}\n}}"),
        format!("impl<X: M<{{ 1 }}>> Debug for T<X> {{\n    {FMT}\n}}"),
        "pub struct T<const N: usize = { 3 }> {\n    pub base_url: String,\n}".to_owned(),
        "pub struct T where [u8; 4]: Copy {\n    pub base_url: String,\n}".to_owned(),
        "pub enum T<const N: usize = { 3 }> {\n    A { base_url: String },\n}".to_owned(),
    ];
    for text in headers {
        let source = planted_text(text);
        assert_eq!(
            unfollowed_headers(&source.tokens()).len(),
            1,
            "not refused: {}",
            source.text
        );
    }
    let passed = [
        "pub struct Txid([u8; 32]);".to_owned(),
        "pub struct Unit;".to_owned(),
        "struct InOrder<'a>(&'a [(String, String)]);".to_owned(),
        "impl From<[u8; 32]> for T {\n    fn from(_: [u8; 32]) -> Self { T }\n}".to_owned(),
        format!("impl<F: Fn(u8) -> u8> std::fmt::Debug for T<F> where F: Copy {{\n    {FMT}\n}}"),
        "fn g(x: impl std::fmt::Debug) -> [u8; 2] { [0; 2] }".to_owned(),
        planted_type("base_url", "f.debug_struct(\"T\").finish()").text,
    ];
    for text in passed {
        let source = planted_text(text);
        let tokens = source.tokens();
        assert!(
            raw_identifiers(&tokens).is_empty() && unfollowed_headers(&tokens).is_empty(),
            "refused: {}",
            source.text
        );
    }
}

// ---------------------------------------------------------------------------
// The third machine: the `key_args!` macro's hand-written `Debug` names each
// field by `::core::stringify!($field)`, which the field rule cannot read, so
// its `impl Debug for $name` is a row of `FORM_ALLOWED`. This reads the macro's
// invocations and requires every content field (`plaintext`, `ciphertext`,
// `data`) to carry a `redact bytes` or `redact opt` marker, so its value is
// printed through `debug_redact` and never its bytes.
// ---------------------------------------------------------------------------

/// The field names a `key_args!` struct carries that hold the caller's
/// cryptographic content. `data` is a content field only inside the macro (a
/// key-related call's payload); outside it, `data` says nothing of its own.
const KEY_ARGS_CONTENT_FIELDS: &[&str] = &["plaintext", "ciphertext", "data"];

/// The content fields declared inside each `key_args!` invocation in `source`,
/// each with whether a `redact bytes` or `redact opt` marker stands right
/// before its `pub`. A `key_args!` invocation is `key_args ! { .. }`, read to
/// its closing brace; the macro's own definition (`macro_rules! key_args`) and
/// its `@debug_value` arms are not invocations and are not read.
fn key_args_content_fields(source: &Source) -> Vec<(String, bool)> {
    let tokens = source.tokens();
    let mut out = Vec::new();
    for at in 0..tokens.len() {
        if tokens[at].text != "key_args"
            || tokens.get(at + 1).map(|t| t.text) != Some("!")
            || tokens.get(at + 2).map(|t| t.text) != Some("{")
        {
            continue;
        }
        let open = at + 2;
        let end = arch_support::group_end(&tokens, open);
        let body = &tokens[open + 1..end.saturating_sub(1).max(open + 1)];
        for k in 0..body.len() {
            if body[k].text != "pub" {
                continue;
            }
            let (Some(name), Some(colon)) = (body.get(k + 1), body.get(k + 2)) else {
                continue;
            };
            if colon.text != ":" || !KEY_ARGS_CONTENT_FIELDS.contains(&name.text) {
                continue;
            }
            let marked = k >= 2
                && body[k - 2].text == "redact"
                && matches!(body[k - 1].text, "bytes" | "opt");
            out.push((name.text.to_owned(), marked));
        }
    }
    out
}

#[test]
fn every_key_args_content_field_is_marked_redact_1669() {
    let sources = arch_support::sources();
    let source = sources
        .iter()
        .find(|s| s.path == "src/wallet/key_args.rs")
        .expect("src/wallet/key_args.rs is a source");
    let fields = key_args_content_fields(source);
    let unmarked: Vec<&str> = fields
        .iter()
        .filter(|(_, marked)| !marked)
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(
        unmarked.is_empty(),
        "key_args! content fields with no `redact bytes`/`redact opt` marker (the macro's \
         Debug would print their bytes): {unmarked:?}"
    );
    // The reader is not blind: the six content fields the key-related calls
    // carry (plaintext, ciphertext, and the four `data`) are found and read.
    assert_eq!(
        fields.len(),
        6,
        "expected six key_args content fields, found {}: {fields:?}",
        fields.len()
    );
}

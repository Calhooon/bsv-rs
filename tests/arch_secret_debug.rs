//! The rule every `Debug`, every `Display` and every `tracing` event under
//! `src/` follows (#1671), stated here once; the machines below hold what
//! they can of it by name, and `tests/secret_debug.rs` and
//! `tests/secret_debug_content_1671.rs` pin each type's output.
//!
//! NEVER PRINTED WHOLE (a length `<N bytes>`, a count `<N items>`, the
//! names beside `<redacted>`, or a URL through `crate::util::debug_redact::Url`):
//! (a) a key that signs or decrypts, a credential, and what an application
//! keeps to spend an output (`custom_instructions`); (b) what a caller or a
//! peer would keep from a log's reader: a body, a payload, a message, a
//! stored value, a plaintext or a ciphertext, a certificate's field values,
//! the attribute values of an identity query, the texts of a record this
//! crate encrypts before it stores it (a contact's name, notes, tags and
//! metadata), and a codec's or a transport's raw buffer (`Reader`,
//! `Writer`, a socket packet's text), and a lookup host's free-form answer
//! (the length of its JSON text); (c) a URL's user info and query, whatever
//! the field that holds the URL is named (a storage advertisement's hosted
//! location). A keyring's values are keys that decrypt a field, under every
//! name a keyring has (`publicly_revealed_keyring` too).
//!
//! PRINTED WHOLE: public keys, txids, scripts and chain data; and the names
//! and display texts a caller hands a wallet in the clear as an index or a
//! label: a basket, a label, a tag, an action's description, a payment's
//! derivation prefix and suffix, an originator; a registry definition's
//! texts and an identity resolved from published certificates (published
//! data); a broadcaster's failure description. A service's failure answer
//! is the service's own text and is written as received within a stated
//! bound, class (D) below. A type's text form, reached only by a conversion the
//! caller names, writes the value; no error text or log line of the crate
//! writes one.
//!
//! A TEXT FROM A CALLER OR FROM OUTSIDE, in every error text under `src/`,
//! in four classes.
//! (A) A refused text that was wanted as a value (an address, a key in any
//! text form, a hex, base58 or base64 text, a script's text form or one
//! token of it, a number's text, a version, a mode or type tag, a URL) is
//! written as the kind that was wanted and the refused text's length in
//! characters, never the text; a decoder may name the one character it
//! could not read and its offset; always so when the text came from outside
//! (a peer's message, a host's, a service's or a wallet's answer). A typed
//! read's refusal is held the same way: the crate's one JSON reader writes a
//! refused string as its length and a refused number, boolean or character
//! as its kind (`an integer`, `a number`, `a boolean`, `a character`), never
//! its value, and `TYPED_READ_CUSTOM` below holds every typed read's own
//! `custom` error. (B) A name may be written: a member, field, header,
//! flag, service, topic, protocol, basket, key-value key or certificate
//! field name used as an index, bounded where it comes from outside (a
//! certificate's field name past its 50 bytes is written as its length).
//! (C) A public identifier that parsed may be written: a txid, an outpoint,
//! a public key, a content address, a session nonce. (D) A failure answer
//! may be written within a stated bound: a service's or a peer's own
//! description of its failure (its status line's phrase, its body or a
//! preview of it, a member of its body), since a person reading a log needs
//! what the service said; and where the URL the request was given and the
//! URL the answer came from (the HTTP client's own record) differ once
//! parsed, where either does not parse, or where the URL given holds a
//! secret part (read by the parser this crate's HTTP client sends it by: a
//! user name or a password of any length, a query, the whole text after
//! `?` up to `#`, of 8 bytes or more, or a fragment of as many), the
//! answer's text is not written at all: in its place stand fixed words with
//! its length in bytes, and a status line carries the phrase this crate
//! computes from the number (`crate::util::debug_redact::AnswerText`, the
//! one place, deciding once from the two URLs alone; nothing of the answer
//! is searched, since an answer can hold a secret part in an encoding its
//! sender chooses).
//! `ANSWER_TEXT_SITES` below enumerates the (D) sites, each with what it
//! writes and its bound in units, and a function under `src/` that turns an
//! answer's bytes or status into text is refused until it is a row; a (D)
//! row's site holds the decision or names the door that does, and no cell
//! excuses one from it. Every production call of the decision's
//! constructors reads a `.url` among its arguments, the answer's own by
//! review (`every_answer_text_decision_reads_the_url_the_answer_came_from_1671`
//! reads tokens, so a `.url` of another value would pass it).
//! An unauthenticated answer's status text is written within 128 UTF-16
//! units and the preview of its body within 512; a broadcaster's, the
//! storage uploader's and a wallet's failure answer within that door's
//! response cap in bytes. What the (D) rule cannot see: a member of an
//! answer read by a typed read and written by a function that holds none of
//! the three names it reads (each such door is a row by its redaction call,
//! or stated in its row). The wallet wire's error frame of a success answer
//! is a row (`error_frame_written`): its message, a wallet's own
//! description of its failure, is written as the decision says, within the
//! wallet wire's frame bound of 256 MiB in bytes, an answer past it refused
//! before it is read. Where an answer's text is withheld, what a
//! broadcaster's failure writes is what this crate knows: its `code` and
//! `more`'s `txStatus` only where the service's word is, byte for byte, one
//! of the broadcaster's fixed status words, a code this crate made as made,
//! and each id of `more`'s `competingTxs` that parses as a transaction id;
//! every other text is
//! withheld. Of the four classes: an authenticated answer's header value, its payment
//! version and a requested-certificates header's value are (A), written as
//! `a header value of N characters` and `a version text of N characters`;
//! an answer's header name is (B), written while it is at most 64 bytes
//! long and as its length past that, and so is the name a request's
//! duplicate-header refusal writes; a session nonce that names no session
//! is (A), a refused text and no identifier that parsed, written as
//! `a nonce of N characters`; an originator that makes no origin is
//! (B), a name the caller hands in the clear, on the printed-whole list
//! above. A JSON text that does not parse is (A): the authenticated
//! transport's refusal names the one character it could not read, its
//! position and the text's length in characters, never a sample of the
//! text (a text that is one of four fixed words is named by that word), and
//! the crate's one JSON reader names a line and a column. No vector is
//! edited: where a recorded cell's sentence is not this crate's, the test
//! that replays the vector names the cell in an enumerated list of pinned
//! length (`tests/auth_fetch_423_response.rs`,
//! `tests/auth_fetch_423_payment.rs`,
//! `tests/auth_transport_refusal_words_410.rs`), or derives this crate's
//! words from the cell by one stated transform whose count of changed cells
//! is pinned (`without_sample` of the last, 44 cells).
//! `tests/secret_error_text.rs` hands each mended door a marker text and
//! reads the error's `Display` and `Debug`.
//!
//! A type that holds secret material never derives `Debug` (the API read of
//! 2026-11-10, C-DEBUG; widened by the fold of PR #851): a derived `Debug`
//! prints every field, so a `{:?}` in a dependent's log line or panic writes
//! the secret. Such a type writes its own `Debug`, naming itself and
//! redacting (`tests/secret_debug.rs` pins what each prints).
//!
//! THE CONTRACT OF THE `Debug` RULES. They hold against what a contributor
//! writes by habit or by mistake, and refuse the forms they cannot read; a
//! spelling written to hide a field is review's. In three lists:
//! - HELD: a derived `Debug` (by `Debug` or any path to it, `fmt::Debug`,
//!   `std::fmt::Debug`, `::core::fmt::Debug`) of a struct, of an enum's struct
//!   variants and of a type with a `where` clause, over a field whose name is
//!   a secret word, ends in a URL or header suffix, or holds a URL word or a
//!   content word as one of its `_`-separated words (`CONTENT_WORDS`:
//!   `request_body`, `raw_payload`, `master_keyring`, `auth_headers`); and in
//!   a hand-written `Debug`, a `.field(..)` whose label or whose value names
//!   such a field (`.field("anything", &self.body)` names `body`), unless the
//!   value is one whole call of a redacting wrapper.
//! - REFUSED UNREAD: a raw identifier; a header the readers cannot follow;
//!   `Debug` bound under another name (`use std::fmt::Debug as Shown`); a
//!   hand-written `Debug` that writes a field of `self` through `write!` or
//!   `writeln!` by a format string with no space (`write!(f, "{}", self.body)`);
//!   in the `Debug` of a type that holds a URL or a content field, any use of
//!   the formatter but the chain read.
//! - REVIEW'S: a field first bound to a local name and then printed
//!   (`let b = &self.body; f.debug_struct("T").field("n", b)`); content under
//!   a name with no word of the lists (`data`, `value`, `inner`); a tuple
//!   struct's fields; a type a macro defines; a format string with a space
//!   that writes a field (the error-text rule reads it for a URL alone).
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
//! Since #1671 a field named `keyring`, `body` or `payload` on a deriving
//! type is caught as well: a keyring's values are keys that decrypt a
//! field, and a body and a payload are a caller's or a peer's content
//! (`the_rule_catches_a_derived_keyring_body_or_payload_1671`). The word
//! rule reads each `_`-separated word of a field's name against
//! `CONTENT_WORDS` (`body`, `bodies`, `payload`, `payloads`, `keyring`,
//! `keyrings`, `plaintext`, `ciphertext`, `headers`), on a deriving type and
//! in a hand-written `Debug`'s `.field(..)`, its label and its value; it
//! newly named 6 fields under `src/`, each a row: `Element`'s `body` (a raw
//! transaction, chain data) in `ALLOWED`, and in `URL_FIELD_ALLOWED` the
//! four HTTP shapes' `headers` (through `HeaderList` or `HeaderMap` under
//! another name), `Digits`' `body` (its length), `UploadInfo`'s
//! `required_headers` (its type's redacting `Debug`), the exchange's `body`
//! (`Bytes` inside its `Result`) and `AcquireCertificateArgs`'
//! `keyring_revealer` (who reveals, no keyring). Content under another name
//! (`data`, `value`, `fields`, `message`, `text`, `result`, `buffer`,
//! `notes`, `metadata`) is not read. `tests/secret_debug.rs` and
//! `tests/secret_debug_content_1671.rs` hold the types they format.
//!
//! What it cannot see, stated: a tuple struct is read by its name alone (a
//! `struct Material(pub [u8; 32])` passes); a field whose name says nothing
//! (`bytes`, `inner`) passes; a type defined by a macro passes. The reader's
//! own shape also passes, read by name alone: a braced body that closes on
//! its declaration's line (`struct S { key: u8 }`); a field not exactly four
//! spaces deeper than its type (eight in an enum's struct variant); a blank
//! line between the attributes and the type. An enum's struct variants, a
//! `where` clause and a derive by any path are read since #1671
//! (`the_rule_reads_what_habit_writes_1671`).
//!
//! The fourth machine reads an error's text (`no_error_text_writes_a_url_or_an_http_error_whole_1671`):
//! under `src/`, no sentence of a format macro (`format!`, `write!`,
//! `panic!`, the log macros and their kin) names a place one of whose
//! `_`-separated words is `url`, `uri`, `host` or `endpoint` (or their
//! plurals) by its text, as a placeholder or an argument, a constant's
//! all-capital name aside (it writes through
//! `crate::util::debug_redact::Url`), and none
//! writes an HTTP client error without `transport_fault::HttpError`: an
//! argument of a function whose parameter is typed `reqwest::Error`, a
//! binding of a variant that holds one, or a `map_err` closure's argument
//! after a send, a body read or a client build. `SENTENCE_URL_ALLOWED` names
//! each reviewed exception and an entry naming no site is refused; each
//! shape is planted (`the_error_text_rule_catches_each_shape_and_passes_the_routed_one_1671`).
//! What it cannot see, stated: an error passed on by `?` or by a `From`
//! conversion, held behind a generic or a box, rebound with `let`, or handed
//! to a closure of a function it does not read; a URL under a name with none
//! of those words (`target`, `location`), or bound by `let` to such a name;
//! a sentence a helper function writes from a URL it takes under such a
//! name; a `Display` impl's or a `thiserror` attribute's text; a format
//! string with no space (`"{}/upload"`, read as a URL built, not a
//! sentence). `tests/secret_error_text.rs` holds those at the doors, running
//! each one's error against a closed port or a mock with `SECRET` in the
//! URL's user info, query and fragment: the policy fetch, the WhatsOnChain,
//! ARC and Teranode broadcasters, the two chain trackers, the HTTP wallet
//! substrates (which refuse such a URL and name a bare origin), the overlay's
//! lookup and broadcast facilitators, the authenticated transport and its
//! fallback; the storage downloader's door is crate-private and its four
//! errors are held by `a_download_error_names_its_host_redacted_1671`.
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
    // What an application keeps beside an output to spend it later (#1671):
    // it can hold a spending secret, so it prints as a length.
    "custom_instructions",
    // Two names that say nothing of what they hold (#1671): a keyring
    // revealed to decrypt a field, and a URL held as a location.
    "publicly_revealed_keyring",
    "hosted_file_location",
    // Three names of a caller's or a peer's content (#1671): a keyring's
    // values are keys that decrypt a field, and a body and a payload are
    // what a request, an answer or a message carries.
    "keyring",
    "body",
    "payload",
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
        "src/auth/utils/payment_transport.rs",
        "PaymentTransportLimits",
        "`body` is a byte limit, a number, not a body",
    ),
    (
        "src/kvstore/interpreter.rs",
        "KVStoreContext",
        "`key` is the store's key name, public on the token",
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
        "src/identity/types.rs",
        "DisplayableIdentity",
        "`avatar_url`, `badge_*_url`: an identity's published image and link",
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
    (
        "src/transaction/beef_stream/element.rs",
        "Element",
        "`body` of the `Tx` variant is a raw transaction read from a BEEF, chain data",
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

/// The open delimiter of a macro call at `tokens[at]` (`name!(..)`,
/// `name![..]`, `name! {..}`): the index of its group's first token.
fn macro_group(tokens: &[Token<'_>], at: usize) -> Option<usize> {
    (!tokens[at].literal
        && tokens.get(at + 1).is_some_and(|t| t.text == "!")
        && tokens
            .get(at + 2)
            .is_some_and(|t| matches!(t.text, "(" | "[" | "{")))
    .then_some(at + 2)
}

/// Whether an attribute's tokens (inside its `[..]`) derive `Debug`: a
/// `derive(..)` list, at the top or inside a `cfg_attr(..)`, one of whose
/// members is `Debug` by any path (`fmt::Debug`, `std::fmt::Debug`,
/// `::core::fmt::Debug`).
fn derives_debug(attribute: &[Token<'_>]) -> bool {
    (0..attribute.len()).any(|at| {
        if attribute[at].literal
            || attribute[at].text != "derive"
            || attribute.get(at + 1).is_none_or(|t| t.text != "(")
        {
            return false;
        }
        let end = arch_support::group_end(attribute, at + 1);
        let list = &attribute[at + 2..end.saturating_sub(1).max(at + 2)];
        list.split(|t| t.text == ",")
            .any(|member| member.last().is_some_and(|t| t.text == "Debug"))
    })
}

/// The named fields of the braced body that opens at `tokens[open]`, at any
/// depth (an enum's struct variants too): each identifier that stands before
/// a `:` after `{`, `,`, a visibility or an attribute.
fn body_fields<'a>(tokens: &[Token<'a>], open: usize) -> Vec<(usize, &'a str)> {
    let body = &tokens[open..arch_support::group_end(tokens, open)];
    (1..body.len().saturating_sub(1))
        .filter(|&k| {
            body[k + 1].text == ":"
                && !body[k].literal
                && is_identifier(body[k].text)
                && matches!(body[k - 1].text, "{" | "," | "pub" | ")" | "]")
        })
        .map(|k| (body[k].line, body[k].text))
        .collect()
}

/// A derive of `Debug` this rule cannot read: on an item that is no
/// `struct` or `enum` the reader follows.
const DERIVE_NOT_READ: &str = "a derive of `Debug` on an item this rule does not read";

/// `(line, type, reasons)` of every type in `text` that derives `Debug` and
/// matches the secret list, read by tokens (comments and strings are never
/// code); a derive the reader cannot follow to a `struct` or an `enum` is
/// `(line, "", [DERIVE_NOT_READ])`. A type a macro defines (`struct $name`)
/// is review's.
fn findings(text: &str) -> Vec<(usize, String, Vec<String>)> {
    let source = Source {
        path: String::new(),
        text: text.to_owned(),
    };
    let tokens = source.raw_tokens();
    let mut out = Vec::new();
    let mut at = 0;
    while at < tokens.len() {
        if tokens[at].literal || tokens[at].text != "#" {
            at += 1;
            continue;
        }
        // The attributes above one item, read whole.
        let (first, mut k, mut debug) = (tokens[at].line, at, false);
        while tokens.get(k).is_some_and(|t| !t.literal && t.text == "#") {
            let open = k + 1 + usize::from(tokens.get(k + 1).is_some_and(|t| t.text == "!"));
            if tokens.get(open).is_none_or(|t| t.text != "[") {
                break;
            }
            let end = arch_support::group_end(&tokens, open);
            debug |= derives_debug(&tokens[open + 1..end.saturating_sub(1).max(open + 1)]);
            k = end;
        }
        at = k.max(at + 1);
        if !debug {
            continue;
        }
        if tokens.get(k).is_some_and(|t| t.text == "pub") {
            k += 1;
            if tokens.get(k).is_some_and(|t| t.text == "(") {
                k = arch_support::group_end(&tokens, k);
            }
        }
        let keyword = tokens.get(k).map_or("", |t| t.text);
        let name = tokens.get(k + 1).map_or("", |t| t.text);
        if name.starts_with('$') || keyword.starts_with('$') {
            continue;
        }
        if !matches!(keyword, "struct" | "enum") || !is_identifier(name) {
            out.push((first, String::new(), vec![DERIVE_NOT_READ.to_owned()]));
            continue;
        }
        let mut reasons = Vec::new();
        let snake_name = snake(name);
        for word in SECRET_TYPE_WORDS {
            if snake_name.contains(word) {
                reasons.push(format!("name has `{word}`"));
            }
        }
        if let Some(open) = type_body(&tokens, k + 2) {
            for (_, field) in body_fields(&tokens, open) {
                if is_guarded_field(field) {
                    reasons.push(format!("field `{field}`"));
                }
            }
        }
        if !reasons.is_empty() {
            out.push((tokens[k].line, name.to_owned(), reasons));
        }
    }
    out
}

/// Words of a content field and of a header set: a field one of whose
/// `_`-separated words is one of these, in any letter case, holds a
/// caller's or a peer's content (`request_body`, `raw_payload`,
/// `master_keyring`, `auth_headers`), as a URL word marks a URL field.
const CONTENT_WORDS: &[&str] = &[
    "body",
    "bodies",
    "payload",
    "payloads",
    "keyring",
    "keyrings",
    "plaintext",
    "ciphertext",
    "headers",
];

/// Whether one of a name's `_`-separated words is a content word.
fn has_content_word(name: &str) -> bool {
    name.split('_')
        .any(|word| CONTENT_WORDS.iter().any(|w| word.eq_ignore_ascii_case(w)))
}

/// THE ONE PREDICATE of every `Debug` rule here: whether a field is
/// guarded. A name of `SECRET_FIELD_WORDS`, a name ending in a suffix of
/// `SECRET_FIELD_SUFFIXES`, a name with a URL word (`is_url_field`) or a
/// content word (`has_content_word`), or a name of `CONTENT_FIELDS`. The
/// derived rule, the hand-written field rule, the form rule's holders and
/// the wrapper-name rule each read this alone, and
/// `every_word_of_every_list_is_refused_in_every_form_1671` holds each word
/// of each list against each form.
fn is_guarded_field(field: &str) -> bool {
    SECRET_FIELD_WORDS.contains(&field)
        || SECRET_FIELD_SUFFIXES.iter().any(|s| field.ends_with(s))
        || is_url_field(field)
        || has_content_word(field)
        || CONTENT_FIELDS.contains(&field)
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
            // A field is read at any depth of the body's braces.
            ("Plain".to_owned(), vec!["field `seed`".to_owned()]),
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
        <[(
            usize,
            std::string::String,
            std::vec::Vec<std::string::String>
        ); 0]>::default()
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
        <[(
            usize,
            std::string::String,
            std::vec::Vec<std::string::String>
        ); 0]>::default()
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
        "publicly_revealed_keyring: IndexMap<String, String>",
        "hosted_file_location: String",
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
        <[(
            usize,
            std::string::String,
            std::vec::Vec<std::string::String>
        ); 0]>::default()
    );
}

/// An output's `custom_instructions` on the derived-type rule (#1671): what an
/// application keeps to spend an output, derived whole on a type, is caught.
#[test]
fn the_rule_catches_derived_custom_instructions_1671() {
    let planted = "#[derive(Debug, Clone)]\npub struct Planted {\n    pub custom_instructions: Option<String>,\n}\n";
    assert!(findings(planted).iter().any(|f| f.1 == "Planted"));
}

/// A `keyring`, a `body` and a `payload` on the derived-type rule (#1671):
/// each derived whole on a type is caught, and a name that only holds one
/// of the words (`body_bytes`, `payload_length`) is not.
#[test]
fn the_rule_catches_a_derived_keyring_body_or_payload_1671() {
    for field in [
        "keyring: IndexMap<String, String>",
        "body: Vec<u8>",
        "payload: Option<Vec<u8>>",
    ] {
        let text =
            format!("#[derive(Debug, Clone)]\npub struct Planted {{\n    pub {field},\n}}\n");
        assert!(
            findings(&text).iter().any(|f| f.1 == "Planted"),
            "not caught: {field}"
        );
    }
    // Since the word rule, a name that holds a content word beside another
    // is caught too; a word that merely begins with one is not.
    for field in [
        "body_bytes: usize",
        "raw_payload: Vec<u8>",
        "master_keyring: Keyring",
    ] {
        let text = format!("#[derive(Debug)]\npub struct Planted {{\n    pub {field},\n}}\n");
        assert!(
            findings(&text).iter().any(|f| f.1 == "Planted"),
            "not caught: {field}"
        );
    }
    let unseen = "#[derive(Debug)]\npub struct Plain {\n    pub bodyguard: u8,\n    pub payloadish: u32,\n}\n";
    assert_eq!(
        findings(unseen),
        <[(usize, String, Vec<String>); 0]>::default()
    );
}

/// What habit writes, each planted and caught (#1671): a derive spelled by
/// a path, the fields of an enum's struct variants (over several lines and
/// on the variant's line), the fields of a type with a `where` clause, a
/// content word beside another in a field's name, and in a hand-written
/// `Debug` a content field handed under another label.
#[test]
fn the_rule_reads_what_habit_writes_1671() {
    let derived = [
        "#[derive(fmt::Debug)]\npub struct Planted {\n    seed: [u8; 32],\n}\n",
        "#[derive(Clone, std::fmt::Debug)]\npub struct Planted {\n    seed: [u8; 32],\n}\n",
        "#[derive(::core::fmt::Debug)]\npub struct Planted {\n    seed: [u8; 32],\n}\n",
        "#[derive(Debug)]\npub enum Planted {\n    Plain,\n    Held {\n        seed: [u8; 32],\n    },\n}\n",
        "#[derive(Debug)]\npub enum Planted {\n    Held { id: u8, password: String },\n}\n",
        "#[derive(Debug)]\npub struct Planted<X>\nwhere\n    X: Copy,\n{\n    pub body: X,\n}\n",
        "#[derive(Debug)]\npub struct Planted {\n    pub request_body: Vec<u8>,\n}\n",
        "#[derive(Debug)]\npub struct Planted {\n    pub auth_headers: Vec<u8>,\n}\n",
        "#[derive(Debug)]\npub struct Planted {\n    pub api_key: String,\n}\n",
    ];
    for text in derived {
        assert!(
            findings(text).iter().any(|f| f.1 == "Planted"),
            "not caught: {text}"
        );
    }
    let passed =
        "#[derive(Debug)]\npub struct Plain<X>\nwhere\n    X: Copy,\n{\n    pub count: X,\n}\n";
    assert_eq!(
        findings(passed),
        <[(usize, String, Vec<String>); 0]>::default()
    );
    for (label, value) in [
        ("anything", "&self.body"),
        ("n", "&self.raw_payload"),
        ("k", "&self.keyring"),
    ] {
        let source = planted("", &format!(".field(\"{label}\", {value}).finish()"));
        assert_eq!(raw_names(&source), [label], "not caught: {value}");
    }
    let routed = planted(
        "",
        ".field(\"anything\", &crate::util::debug_redact::Bytes(&self.body)).finish()",
    );
    assert_eq!(raw_names(&routed), Vec::<String>::new());
}

/// What the readers cannot read, refused unread (#1671): `Debug` bound
/// under another name, and a hand-written `Debug` that writes a field of
/// `self` by a format string with no space; a method's answer so written,
/// and a format string with a space, pass this rule.
#[test]
fn the_readers_refuse_a_renamed_debug_and_a_spaceless_write_of_a_field_1671() {
    for text in [
        "use std::fmt::Debug as Shown;",
        "use core::fmt::{Debug as D, Formatter};",
    ] {
        let source = Source {
            path: "planted.rs".to_owned(),
            text: text.to_owned(),
        };
        assert_eq!(
            renamed_debug(&source.tokens()).len(),
            1,
            "not refused: {text}"
        );
    }
    let body = |write: &str| Source {
        path: "planted.rs".to_owned(),
        text: format!(
            "impl std::fmt::Debug for T {{\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) \
             -> std::fmt::Result {{\n        {write}\n    }}\n}}\n"
        ),
    };
    for write in [
        "write!(f, \"{}\", self.body)",
        "writeln!(f, \"T({})\", self.payload)",
    ] {
        assert_eq!(
            spaceless_field_writes(&body(write).tokens()).len(),
            1,
            "not refused: {write}"
        );
    }
    for write in [
        "write!(f, \"T({})\", self.to_hex())",
        "write!(f, \"T of {}\", self.body)",
    ] {
        assert!(
            spaceless_field_writes(&body(write).tokens()).is_empty(),
            "refused: {write}"
        );
    }
}

/// An output's `custom_instructions` on the hand-written rule (#1671):
/// printed whole it is caught, through `OptBytes` it passes.
#[test]
fn the_hand_written_rule_catches_raw_custom_instructions_1671() {
    let raw = planted(
        "",
        ".field(\"custom_instructions\", &self.custom_instructions).finish()",
    );
    assert_eq!(raw_names(&raw), ["custom_instructions"]);
    let routed = planted(
        "",
        ".field(\"custom_instructions\", &crate::util::debug_redact::OptBytes(&self.custom_instructions)).finish()",
    );
    assert_eq!(raw_names(&routed), Vec::<String>::new());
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

/// The field names of the content class: the caller's cryptographic content
/// and an output's `custom_instructions` (#1671), printed through
/// `Bytes`/`OptBytes` (a payload, a text) or `RedactedMap`/
/// `OptionRedactedMap` (a certificate's decrypted fields); and two names
/// that say nothing of what they hold, a keyring revealed to decrypt a field
/// (`RedactedMap`) and a URL held as a location (`Url`).
const CONTENT_FIELDS: &[&str] = &[
    "plaintext",
    "ciphertext",
    "decrypted_fields",
    "custom_instructions",
    "publicly_revealed_keyring",
    "hosted_file_location",
];

/// Whether a field must be redacted in a hand-written `Debug`: a URL field, the
/// overlay `host` (a URL, routed through `Url`), or a content field. A
/// key-related call's `data` field is redacted through the `key_args!` marker
/// (`every_key_args_content_field_is_marked_redact_1669`), not here, so `data`
/// is not a content field for this reader; outside that macro `data` is a
/// field that says nothing of its own.
fn must_redact(name: &str) -> bool {
    is_guarded_field(name)
}

/// Whether a `.field(..)`'s name or an identifier of its value names a field
/// the field rule requires routed: one `must_redact` takes, or one with a
/// content word (`has_content_word`: `body`, `request_body`, `headers`).
/// The form and wrapper-name rules read `must_redact` alone.
fn printed_must_redact(name: &str) -> bool {
    is_guarded_field(name)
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
    hand_written_fields(source, must_redact)
}

/// Every `.field("<name>", <value>)` in `source` whose name, or an
/// identifier of whose value, `takes` (`.field("anything", &self.body)`
/// names the field `body`), each with whether the value is routed.
fn hand_written_fields(source: &Source, takes: fn(&str) -> bool) -> Vec<UrlField> {
    let tokens = source.tokens();
    let in_scope = wrappers_in_scope(&tokens);
    (0..tokens.len())
        .filter_map(|at| named_field(&tokens, at))
        .filter(|(name, _, value)| takes(name) || value.iter().any(|t| !t.literal && takes(t.text)))
        .map(|(name, line, value)| UrlField {
            line,
            name: name.to_owned(),
            routed: routes_through_debug_redact(value, &in_scope),
        })
        .collect()
}

/// `(line, field name)` of every URL field of `source` printed raw.
fn hand_written_url_fields_printed_raw(source: &Source) -> Vec<(usize, String)> {
    hand_written_fields(source, printed_must_redact)
        .into_iter()
        .filter(|field| !field.routed)
        .map(|field| (field.line, field.name))
        .collect()
}

/// `(path, field name, reason)`: a hand-written `Debug` that prints a field
/// the field rule takes, other than through one whole wrapper call, and was
/// reviewed. Each entry must still match a site. No URL is among them:
/// every URL routes through `crate::util::debug_redact`.
const URL_FIELD_ALLOWED: &[(&str, &str, &str)] = &[
    (
        "src/kvstore/interpreter.rs",
        "key",
        "a key-value store's key: the lookup name a caller chooses, written in the token's public fields",
    ),
    (
        "src/kvstore/token_validation.rs",
        "key",
        "a key-value store's key: the lookup name a caller chooses, written in the token's public fields",
    ),
    (
        "src/kvstore/types.rs",
        "key",
        "a key-value store's key: the lookup name a caller chooses, written in the token's public fields",
    ),
    (
        "src/kvstore/types.rs",
        "token",
        "an entry's token: its txid, output index, satoshis and BEEF, public on chain",
    ),
    (
        "src/primitives/bsv/polynomial.rs",
        "y",
        "a share's y printed as `<redacted>` by `format_args!`",
    ),
    (
        "src/primitives/bsv/shamir.rs",
        "shares",
        "the count of the shares alone (`self.points.len()`)",
    ),
    (
        "src/primitives/symmetric.rs",
        "key",
        "printed as the literal `[REDACTED]`",
    ),
    (
        "src/transaction/credential_debug.rs",
        "api_key",
        "printed through the file's `Credential`: `Some(<redacted>)` or `None`",
    ),
    (
        "src/transaction/credential_debug.rs",
        "auth_token",
        "printed through the file's `Credential`: `Some(<redacted>)` or `None`",
    ),
    (
        "src/auth/header_debug.rs",
        "headers",
        "printed through `debug_redact::HeaderList` or `HeaderMap`, bound under another name: every value redacted but a public name's",
    ),
    (
        "src/primitives/number/large/text.rs",
        "body",
        "a number's digits printed as `<N bytes>` by `format_args!`; `debug_redact` is built with `transaction` alone",
    ),
    (
        "src/storage/types.rs",
        "required_headers",
        "`RequiredHeaders`' own `Debug` redacts every value but a public name's",
    ),
    (
        "src/util/idle_gap.rs",
        "body",
        "an answer's body or its failure: the bytes through `debug_redact::Bytes` inside the `Result`",
    ),
    (
        "src/wallet/url_debug.rs",
        "keyring_revealer",
        "names who reveals a keyring, the certifier or a public key; no keyring value",
    ),
];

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
                .any(|(p, n, _)| *p == source.path && *n == name)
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
    for (path, name, _) in URL_FIELD_ALLOWED {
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
    assert_eq!(raw_names(&redacted), Vec::<String>::new());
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
    assert_eq!(raw_names(&redacted), Vec::<String>::new());
    assert_eq!(hand_written_url_fields(&redacted).len(), 4);

    // An optional decrypted-fields map routes through `OptionRedactedMap`.
    let optional = planted(
        "",
        ".field(\"decrypted_fields\", &crate::util::debug_redact::OptionRedactedMap(&self.decrypted_fields)).finish()",
    );
    assert_eq!(raw_names(&optional), Vec::<String>::new());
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
        Vec::<String>::new()
    );

    let routed = ".field(\n            \"base_url\",\n            &crate::util::debug_redact::Url(&self.base_url),\n        )\n        .field(r\"policy_url\", &crate::util::debug_redact::Url(&self.policy_url))\n        .finish_non_exhaustive()";
    let source = planted("#[cfg_attr(feature = \"x\", allow(dead_code))]", routed);
    assert_eq!(raw_names(&source), Vec::<String>::new());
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
/// not the count the tree has is refused as stale. Two today: the `key_args!`
/// macro's `impl Debug for $name` (a type a macro's parameter names, read as
/// `<no plain path>`) names each field by `::core::stringify!($field)`, which
/// the field rule cannot read; every content field a `key_args!` struct
/// carries is marked `redact`
/// (`every_key_args_content_field_is_marked_redact_1669`), so its value is
/// printed through `debug_redact` and never its bytes; and `output_debug!`
/// (#1671), the `Debug` of the six records that carry `custom_instructions`,
/// which names its type and every other field by `stringify!` and prints
/// `custom_instructions` through `OptBytes`, a `.field` the field rule reads.
const FORM_ALLOWED: &[(&str, &str, usize, &str)] = &[
    (
        "src/compat/bip39/redact.rs",
        "Mnemonic",
        1,
        "writes the word count and the language through `write!`, never a word",
    ),
    (
        "src/util/json.rs",
        "Refusal",
        1,
        "a tuple type with no field, its `Debug` the inner error's; another type named `Refusal` holds a guarded field",
    ),
    (
        "src/wallet/key_args.rs",
        "<no plain path>",
        1,
        "the key_args! macro names each field by stringify!; every content field is marked redact",
    ),
    (
        "src/wallet/output_debug.rs",
        "<no plain path>",
        1,
        "output_debug! names its type and its other fields by stringify!; custom_instructions prints through OptBytes",
    ),
];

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
    assert_eq!(refused_forms(&builder), Vec::<String>::new());
    assert_eq!(
        held_debug_impls(
            &builder,
            &types_with_a_url_field(std::slice::from_ref(&builder))
        ),
        [(5, "T".to_owned())]
    );
    let no_url = planted_type("label", "write!(f, \"T({})\", self.label)");
    assert_eq!(refused_forms(&no_url), Vec::<String>::new());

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
        <[(usize, std::string::String); 0]>::default()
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
        Vec::<String>::new()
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

/// `(line, form)` of each `Debug` bound under another name
/// (`use std::fmt::Debug as Shown;`, `use core::fmt::{Debug as D}`): the
/// readers find a hand-written `Debug` by the name `Debug` before `for`, so
/// an `impl Shown for T` is not read (#1671).
fn renamed_debug(tokens: &[Token<'_>]) -> Vec<(usize, String)> {
    tokens
        .windows(2)
        .filter(|w| !w[0].literal && w[0].text == "Debug" && w[1].text == "as")
        .map(|w| {
            (
                w[0].line,
                format!("{NOT_READ}: `Debug` bound under another name"),
            )
        })
        .collect()
}

/// `(line, form)` of each `write!` or `writeln!` in a hand-written `Debug`
/// whose format string holds a placeholder and no space and which is handed
/// a named field of `self` (`write!(f, "{}", self.body)`): the error-text
/// rule reads a format string with no space as a URL built, not a sentence,
/// and the field rule reads `.field(..)` alone, so neither reads it (#1671).
fn spaceless_field_writes(tokens: &[Token<'_>]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for found in hand_written_debug_impls(tokens) {
        let body = found.body;
        for at in 0..body.len() {
            let Some(open) =
                macro_group(body, at).filter(|_| matches!(body[at].text, "write" | "writeln"))
            else {
                continue;
            };
            let call = &body[open..arch_support::group_end(body, open)];
            let spaceless = call
                .iter()
                .find(|t| t.literal)
                .is_some_and(|t| t.text.contains('{') && !t.text.contains(' '));
            // `self.<name>` not called: a field, not a method's answer.
            let named = call.windows(4).any(|w| {
                w[0].text == "self"
                    && w[1].text == "."
                    && !w[2].literal
                    && is_identifier(w[2].text)
                    && w[3].text != "("
            });
            if spaceless && named {
                out.push((
                    body[at].line,
                    format!("{NOT_READ}: a `Debug` that writes a field of `self` by a format string with no space"),
                ));
            }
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
            .chain(renamed_debug(&tokens))
            .chain(spaceless_field_writes(&tokens))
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

// ---------------------------------------------------------------------------
// The fourth machine: an error's text. A sentence a format macro writes (its
// format string holds a space) names no URL by its text whole, and no HTTP
// client error is written by its own `Display`, whose ` for url (<url>)`
// carries the request URL whole: such a URL is written through
// `crate::util::debug_redact::Url` and such an error through
// `transport_fault::HttpError`, which prints its URL through `Url`.
// ---------------------------------------------------------------------------

/// The macros that write a format string.
const FORMAT_MACROS: &[&str] = &[
    "format",
    "format_args",
    "write",
    "writeln",
    "print",
    "println",
    "eprint",
    "eprintln",
    "panic",
    "unreachable",
    "todo",
    "unimplemented",
    "trace",
    "debug",
    "info",
    "warn",
    "error",
];

/// The sentences that name a URL by its text and stay so, each with the
/// reason it was reviewed: (file, the URL's name, reason). An entry naming no
/// site the rule finds is refused.
const SENTENCE_URL_ALLOWED: &[(&str, &str, &str)] = &[(
    "src/storage/downloader.rs",
    "uhrp_url",
    "a UHRP content address (`uhrp://<hash>`), the hash of public content, no credential",
)];

/// The format macro calls of `tokens`: (the macro's opening paren, its end).
fn format_calls(tokens: &[Token<'_>]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for at in 0..tokens.len() {
        if let Some(open) =
            macro_group(tokens, at).filter(|_| FORMAT_MACROS.contains(&tokens[at].text))
        {
            out.push((open, arch_support::group_end(tokens, open)));
        }
    }
    out
}

/// A call's arguments, split at the commas of its own depth.
fn arguments<'t, 'a>(tokens: &'t [Token<'a>], open: usize, end: usize) -> Vec<&'t [Token<'a>]> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0i32, open + 1);
    for k in open + 1..end.saturating_sub(1) {
        let t = &tokens[k];
        if t.literal {
            continue;
        }
        match t.text {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            "," if depth == 0 => {
                out.push(&tokens[start..k]);
                start = k + 1;
            }
            _ => {}
        }
    }
    if start < end.saturating_sub(1) {
        out.push(&tokens[start..end - 1]);
    }
    out
}

/// The names a format string's inline placeholders name (`{name}`,
/// `{name:?}`), an escaped `{{` skipped.
fn placeholders(literal: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = literal.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            let rest = &literal[i + 1..];
            let end = rest.find(['}', ':']).unwrap_or(rest.len());
            let name = &rest[..end];
            if !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_') {
                out.push(name.to_owned());
            }
        }
        i += 1;
    }
    out
}

/// The last identifier of an argument that is a bare place (`url`,
/// `&self.base_url`, `name = url`), else `None` (a call, a literal).
fn bare_place<'a>(argument: &[Token<'a>]) -> Option<&'a str> {
    let mut rest = argument;
    if rest.len() > 2 && rest[1].text == "=" {
        rest = &rest[2..];
    }
    while rest.first().is_some_and(|t| t.text == "&") {
        rest = &rest[1..];
    }
    let place = !rest.is_empty()
        && rest.iter().enumerate().all(|(k, t)| {
            !t.literal
                && if k % 2 == 0 {
                    t.text.chars().all(|c| c.is_alphanumeric() || c == '_')
                } else {
                    t.text == "."
                }
        });
    place.then(|| rest[rest.len() - 1].text)
}

/// The words of a place a sentence names that hold a request URL beside a
/// URL field's own (`is_url_field`): a host or an endpoint is the URL asked
/// (`host`, `hosts`, `endpoint`, `host_url`; the storage downloader's and the
/// overlay's hosts are URLs whole, their query among them).
const SENTENCE_URL_WORDS: &[&str] = &["host", "hosts", "endpoint", "endpoints"];

/// Whether a place a sentence names holds a URL: a URL field's name, or a
/// name one of whose `_`-separated words is in `SENTENCE_URL_WORDS`; a
/// constant's name (no lower-case letter, `MAX_QUERY_HOSTS`) is a count, no
/// place.
fn is_sentence_url(name: &str) -> bool {
    let constant = !name.chars().any(|c| c.is_ascii_lowercase());
    !constant
        && (is_url_field(name)
            || name.split('_').any(|word| {
                SENTENCE_URL_WORDS
                    .iter()
                    .any(|w| word.eq_ignore_ascii_case(w))
            }))
}

/// Every sentence of `source` that names a URL by its text: (line, name).
fn sentence_urls(source: &Source) -> Vec<(usize, String)> {
    let tokens = source.tokens();
    let mut out = Vec::new();
    for (open, end) in format_calls(&tokens) {
        let args = arguments(&tokens, open, end);
        let Some(format) = args
            .iter()
            .position(|a| a.len() == 1 && a[0].literal && a[0].text.contains('"'))
        else {
            continue;
        };
        let text = args[format][0].text;
        if !text.contains(' ') {
            continue;
        }
        for name in placeholders(text) {
            if is_sentence_url(&name) {
                out.push((args[format][0].line, name));
            }
        }
        for argument in &args[format + 1..] {
            if let Some(name) = bare_place(argument).filter(|n| is_sentence_url(n)) {
                out.push((argument[0].line, name.to_owned()));
            }
        }
    }
    out
}

/// The names of the functions under `src/` that take an HTTP client error
/// (a parameter typed `reqwest::Error` or `&reqwest::Error`), and the enum
/// variants that hold one (`Read(reqwest::Error)`).
fn http_error_holders(sources: &[Source]) -> (BTreeSet<String>, BTreeSet<String>) {
    let (mut functions, mut variants) = (BTreeSet::new(), BTreeSet::new());
    for source in sources {
        let tokens = source.tokens();
        for at in 0..tokens.len() {
            let typed = tokens[at].text == "reqwest"
                && tokens.get(at + 1).is_some_and(|t| t.text == "::")
                && tokens.get(at + 2).is_some_and(|t| t.text == "Error");
            if !typed {
                continue;
            }
            let mut back = at;
            while back > 0 && tokens[back - 1].text == "&" {
                back -= 1;
            }
            if back >= 2 && tokens[back - 1].text == "(" {
                // A variant `Name(reqwest::Error)`.
                variants.insert(tokens[back - 2].text.to_owned());
            }
            if back >= 2 && tokens[back - 1].text == ":" {
                // A parameter: the function is the nearest `fn <name>` before it.
                if let Some(f) = (0..back).rev().find(|&k| tokens[k].text == "fn") {
                    functions.insert(tokens[f + 1].text.to_owned());
                }
            }
        }
    }
    (functions, variants)
}

/// The scope that ends where the group around `at` ends.
fn enclosing_end(tokens: &[Token<'_>], at: usize) -> usize {
    let mut depth = 0i32;
    for k in (0..at).rev() {
        if tokens[k].literal {
            continue;
        }
        match tokens[k].text {
            ")" | "]" | "}" => depth += 1,
            "(" | "[" | "{" if depth == 0 => return arch_support::group_end(tokens, k),
            "(" | "[" | "{" => depth -= 1,
            _ => {}
        }
    }
    tokens.len()
}

/// Whether the statement a `map_err` at `at` closes sends a request or reads
/// a body (`.send()`, `.chunk()`, `.bytes()`, `.text()`, `.json(..)`,
/// `.build()`, each a method call after a `.`, never a path's segment such
/// as `util::json::from_slice`): its closure's parameter is an HTTP client
/// error.
fn after_an_http_call(tokens: &[Token<'_>], at: usize) -> bool {
    let mut depth = 0i32;
    for k in (0..at).rev() {
        match tokens[k].text {
            ")" | "]" | "}" => depth += 1,
            "(" | "[" | "{" if depth == 0 => return false,
            "(" | "[" | "{" => depth -= 1,
            ";" if depth == 0 => return false,
            _ => {}
        }
        if depth == 0
            && k > 0
            && tokens[k - 1].text == "."
            && arch_support::is_call(
                tokens,
                k,
                &["send", "chunk", "bytes", "text", "json", "build"],
            )
        {
            return true;
        }
    }
    false
}

/// Every HTTP client error of `source` that its own `Display` writes into a
/// text: (line, the binding's name).
fn http_errors_written_whole(
    source: &Source,
    functions: &BTreeSet<String>,
    variants: &BTreeSet<String>,
) -> Vec<(usize, String)> {
    let tokens = source.tokens();
    // (binding, scope start, scope end)
    let mut bindings: Vec<(&str, usize, usize)> = Vec::new();
    for at in 0..tokens.len() {
        let t = tokens[at].text;
        // A parameter `name: &reqwest::Error`: the function's body.
        if t == ":"
            && at >= 1
            && tokens[at + 1..]
                .iter()
                .skip_while(|t| t.text == "&")
                .take(3)
                .map(|t| t.text)
                .eq(["reqwest", "::", "Error"])
        {
            if let Some(body) = (at..tokens.len()).find(|&k| tokens[k].text == "{") {
                bindings.push((
                    tokens[at - 1].text,
                    body,
                    arch_support::group_end(&tokens, body),
                ));
            }
        }
        // A closure `|name|` after `(` or `,`.
        if t == "|"
            && at >= 1
            && matches!(tokens[at - 1].text, "(" | ",")
            && tokens.get(at + 2).is_some_and(|t| t.text == "|")
        {
            let name = tokens[at + 1].text;
            let end = enclosing_end(&tokens, at);
            let body = &tokens[at + 3..end.min(tokens.len())];
            let mapped =
                at >= 2 && tokens[at - 2].text == "map_err" && after_an_http_call(&tokens, at - 2);
            let handed = body.windows(4).any(|w| {
                functions.contains(w[0].text)
                    && w[1].text == "("
                    && (w[2].text == name || (w[2].text == "&" && w[3].text == name))
            });
            if mapped || handed {
                bindings.push((name, at + 3, end));
            }
        }
        // A pattern `Variant(name) =>`.
        if variants.contains(t)
            && tokens.get(at + 1).is_some_and(|t| t.text == "(")
            && tokens.get(at + 3).is_some_and(|t| t.text == ")")
            && tokens.get(at + 4).is_some_and(|t| t.text == "=")
            && tokens.get(at + 5).is_some_and(|t| t.text == ">")
        {
            bindings.push((tokens[at + 2].text, at + 6, enclosing_end(&tokens, at)));
        }
    }
    let calls = format_calls(&tokens);
    let mut out = Vec::new();
    for (name, start, end) in bindings {
        for k in start..end {
            if tokens[k].text == name
                && tokens.get(k + 1).is_some_and(|t| t.text == ".")
                && tokens.get(k + 2).is_some_and(|t| t.text == "to_string")
            {
                out.push((tokens[k].line, name.to_owned()));
            }
        }
        for &(open, close) in calls.iter().filter(|(o, _)| (start..end).contains(o)) {
            for argument in arguments(&tokens, open, close) {
                if argument.len() == 1 && argument[0].literal {
                    if placeholders(argument[0].text).iter().any(|p| p == name) {
                        out.push((argument[0].line, name.to_owned()));
                    }
                } else if bare_place(argument) == Some(name) && argument.len() <= 2 {
                    out.push((argument[0].line, name.to_owned()));
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn production(sources: &[Source]) -> impl Iterator<Item = &Source> {
    sources.iter().filter(|s| !s.path.ends_with("_tests.rs"))
}

#[test]
fn no_error_text_writes_a_url_or_an_http_error_whole_1671() {
    let sources = arch_support::sources();
    let mut refused = Vec::new();
    let mut allowed_seen = BTreeSet::new();
    for source in production(&sources) {
        for (line, name) in sentence_urls(source) {
            if let Some(entry) = SENTENCE_URL_ALLOWED
                .iter()
                .find(|(file, n, _)| *file == source.path && *n == name)
            {
                allowed_seen.insert(entry.0.to_owned() + ":" + entry.1);
                continue;
            }
            refused.push(format!(
                "{}:{line}: a sentence names the URL `{name}` by its text (write it through \
                 crate::util::debug_redact::Url): {}",
                source.path,
                source.line(line)
            ));
        }
    }
    let (functions, variants) = http_error_holders(&sources);
    for source in production(&sources) {
        for (line, name) in http_errors_written_whole(source, &functions, &variants) {
            refused.push(format!(
                "{}:{line}: the HTTP client error `{name}` is written by its own Display, its \
                 request URL whole (write it through transport_fault::HttpError): {}",
                source.path,
                source.line(line)
            ));
        }
    }
    for (file, name, _) in SENTENCE_URL_ALLOWED {
        if !allowed_seen.contains(&format!("{file}:{name}")) {
            refused.push(format!("SENTENCE_URL_ALLOWED names no site: {file} {name}"));
        }
    }
    assert!(refused.is_empty(), "{}", refused.join("\n"));
    // The readers are not blind: the doors that take an HTTP client error
    // are found, and so are the variants that hold one.
    for f in [
        "auth_error",
        "overlay_error",
        "send_failure",
        "tracker_send_error",
    ] {
        assert!(
            functions.contains(f),
            "{f} not read as taking an HTTP client error"
        );
    }
    for v in ["Read", "NotSent"] {
        assert!(
            variants.contains(v),
            "{v} not read as holding an HTTP client error"
        );
    }
}

fn planted_error_text(body: &str) -> Vec<String> {
    let source = Source {
        path: "src/planted.rs".to_owned(),
        text: format!(
            "enum Failure {{ Read(reqwest::Error) }}\n\
             fn takes(e: &reqwest::Error) -> bool {{ e.is_timeout() }}\n\
             fn planted(url: &str, base_url: String, response: R) {{\n{body}\n}}\n"
        ),
    };
    let (functions, variants) = http_error_holders(std::slice::from_ref(&source));
    sentence_urls(&source)
        .into_iter()
        .chain(http_errors_written_whole(&source, &functions, &variants))
        .map(|(_, name)| name)
        .collect()
}

#[test]
fn the_error_text_rule_catches_each_shape_and_passes_the_routed_one_1671() {
    for (shape, body) in [
        ("inline", r#"let _ = format!("refused by {url}");"#),
        ("positional", r#"let _ = format!("refused by {}", url);"#),
        (
            "a field",
            r#"let _ = format!("from {} now", self.base_url);"#,
        ),
        (
            "a reference",
            r#"let _ = format!("from {} now", &base_url);"#,
        ),
        ("named", r#"let _ = format!("from {u} now", u = base_url);"#),
        (
            "an error",
            r#"let _ = response.send().await.map_err(|e| format!("failed: {e}"));"#,
        ),
        (
            "to_string",
            r"let _ = response.chunk().await.map_err(|e| e.to_string());",
        ),
        (
            "a positional error",
            r#"let _ = response.send().map_err(|e| format!("failed: {}", e));"#,
        ),
        (
            "handed",
            r#"let _ = read(|e| if takes(&e) { format!("x {e}") } else { String::new() });"#,
        ),
        (
            "a variant",
            r#"match r { Failure::Read(e) => format!("read: {e}"), }"#,
        ),
        (
            "a parameter",
            "}\nfn wrap(e: &reqwest::Error) -> String { format!(\"wrapped: {e}\") ",
        ),
        (
            "a host",
            r#"let _ = format!("Content hash mismatch from {host}");"#,
        ),
        (
            "a host by position",
            r#"let _ = format!("HTTP {} from {}", status, host);"#,
        ),
        (
            "an endpoint",
            r#"let _ = format!("refused by {}", self.endpoint);"#,
        ),
    ] {
        assert!(
            !planted_error_text(body).is_empty(),
            "the shape `{shape}` was not refused: {body}"
        );
    }
    for body in [
        r#"let _ = format!("refused by {}", crate::util::debug_redact::Url(url));"#,
        r#"let _ = format!("{}/upload", base_url);"#,
        r#"let _ = response.send().await.map_err(|e| format!("failed: {}", HttpError(&e)));"#,
        r#"let _ = response.send().await.map_err(|e| fault::auth_error(&e, "failed"));"#,
        r"match r { Failure::Read(e) => wrap(&e), }",
        r"let _ = crate::util::json::from_slice(m).map_err(|e| e.to_string());",
        r#"let _ = format!("from {} now", crate::util::debug_redact::Url(host));"#,
        r#"let _ = format!("at most {MAX_QUERY_HOSTS} hosts");"#,
    ] {
        assert_eq!(planted_error_text(body), Vec::<String>::new(), "{body}");
    }
}

// ---------------------------------------------------------------------------
// A typed read's own refusal (#1671). What a typed read surfaces carries no
// excerpt of its input beyond one character a decoder names. A `custom` error raised under `src/`
// inside a typed read (a serde `Deserialize` or `Visitor` of the crate)
// writes the kind of text it wanted and the refused text's length, never the
// text. The crate's one JSON reader (`src/util/json.rs`) writes the refusals
// serde makes as lengths, or as a number's or a boolean's kind, and is held
// by its unit tests; every other site is a
// row of `TYPED_READ_CUSTOM` below by its file and its statement's tokens, so
// a new site, or a site whose words change (a refused text formatted in), is
// refused until its row is written and reviewed. A site that hands on
// another door's error (`.map_err(..::custom)`) is classed by what that door
// writes, and the test named in its class holds those words.
// ---------------------------------------------------------------------------

/// No input text: the site writes fixed words, a length, a field's name or
/// a door's error that writes none (`Outpoint::from_string` and
/// `parse_wallet_outpoint` write a refused text's length in characters, held
/// by `tests/secret_error_text.rs`).
const NO_INPUT_TEXT: &str = "writes no input text";

/// A hex or base64 decoder's error: the one character it could not read and
/// its offset, never the text.
const DECODER_CHARACTER: &str =
    "writes no input text but the one character a decoder could not read";

/// Every `custom` error raised in a typed read under `src/` outside the
/// reader: (file, the statement's tokens up to the site, class).
const TYPED_READ_CUSTOM: &[(&str, &str, &str)] = &[
    ("src/auth/certificates/certificate_json.rs", "CertificateType :: from_base64 ( & text ) . map_err ( serde :: de :: Error :: custom", NO_INPUT_TEXT),
    ("src/auth/certificates/certificate_json.rs", "serde :: de :: Error :: custom ( \"Invalid certificate serial number: expected canonical base64\" )", NO_INPUT_TEXT),
    ("src/auth/certificates/certificate_json.rs", "return Err ( serde :: de :: Error :: custom ( format ! ( \"Invalid certificate serial number length: expected 32 bytes, received {}\" , bytes . len ( ) ) )", NO_INPUT_TEXT),
    ("src/auth/certificates/certificate_json.rs", "super :: revocation_outpoint_from_str ( text ) . map ( Some ) . map_err ( de :: Error :: custom", NO_INPUT_TEXT),
    ("src/auth/certificates/certificate_json.rs", "Option :: < String > :: deserialize ( deserializer ) ? . map ( | hex | crate :: primitives :: from_hex ( & hex ) . map_err ( serde :: de :: Error :: custom", DECODER_CHARACTER),
    ("src/auth/types.rs", "Some ( text ) = > Some ( json :: from_str ( text . get ( ) ) . map_err ( | e | serde :: de :: Error :: custom ( format_args ! ( \"certificates: {e}\" ) )", NO_INPUT_TEXT),
    ("src/auth/types.rs", "serde :: de :: Error :: custom ( format_args ! ( \"requestedCertificates: {e}\" ) )", NO_INPUT_TEXT),
    ("src/primitives/ec/public_key.rs", "PublicKey :: from_strict_hex ( v ) . map_err ( serde :: de :: Error :: custom", DECODER_CHARACTER),
    ("src/registry/types/wire.rs", "return Err ( serde_json :: Error :: custom ( NO_VARIANT )", NO_INPUT_TEXT),
    ("src/wallet/types.rs", "hex :: decode ( & s ) . map_err ( serde :: de :: Error :: custom", DECODER_CHARACTER),
    ("src/wallet/types.rs", "Some ( s ) = > hex :: decode ( & s ) . map ( Some ) . map_err ( serde :: de :: Error :: custom", DECODER_CHARACTER),
    ("src/wallet/types.rs", "let bytes = hex :: decode ( text ) . map_err ( E :: custom", DECODER_CHARACTER),
    ("src/wallet/types.rs", "return Err ( E :: custom ( format ! ( \"expected 32 bytes for txid, got {}\" , bytes . len ( ) ) )", NO_INPUT_TEXT),
    ("src/wallet/types.rs", "Txid :: from_hex ( text ) . map_err ( E :: custom", NO_INPUT_TEXT),
    ("src/wallet/types.rs", "Outpoint :: from_string ( s ) . map_err ( de :: Error :: custom", NO_INPUT_TEXT),
    ("src/wallet/types.rs", "let bytes = crate :: primitives :: from_hex ( & hex ) . map_err ( de :: Error :: custom", DECODER_CHARACTER),
    ("src/wallet/types.rs", "return Err ( de :: Error :: custom ( \"txid must be 32 bytes\" )", NO_INPUT_TEXT),
    ("src/wallet/types.rs", "txid = Some ( Txid :: from_hex ( & hex ) . map_err ( de :: Error :: custom", NO_INPUT_TEXT),
    ("src/wallet/types/internalize_output.rs", "return Err ( D :: Error :: custom ( message )", NO_INPUT_TEXT),
    ("src/wallet/types/internalize_output.rs", "return Err ( D :: Error :: custom ( format ! ( \"The {field} parameter must be a plain object\" ) )", NO_INPUT_TEXT),
    ("src/wallet/types/json_forms.rs", "crate :: primitives :: from_base64 ( & String :: deserialize ( deserializer ) ? ) . map_err ( serde :: de :: Error :: custom", DECODER_CHARACTER),
    ("src/wallet/types/json_forms.rs", "\"certifier\" = > Ok ( KeyringRevealer :: Certifier ) , key = > crate :: wallet :: validate_public_key ( key , \"keyringRevealer\" ) . map ( KeyringRevealer :: PublicKey ) . map_err ( serde :: de :: Error :: custom", NO_INPUT_TEXT),
    ("src/wallet/types/json_forms.rs", "hex :: decode ( text ) . map_err ( E :: custom", DECODER_CHARACTER),
    ("src/wallet/types/linkage.rs", "let security_level = SecurityLevel :: from_u8 ( level ) . ok_or_else ( | | serde :: de :: Error :: custom ( \"the security level is not 0, 1 or 2\" )", NO_INPUT_TEXT),
];

/// The `custom` sites of `source`: (line, the statement's tokens from the
/// token after the last `;`, `{` or `}` before it, up to the site: through
/// its call's group when it is called, else through the name).
fn typed_read_custom_sites(source: &Source) -> Vec<(usize, String)> {
    let tokens = source.tokens();
    let mut out = Vec::new();
    for at in 1..tokens.len() {
        let t = &tokens[at];
        if t.literal || t.text != "custom" || tokens[at - 1].text != "::" {
            continue;
        }
        // `Policy::custom` is reqwest's redirect policy, no serde error.
        if at >= 2 && tokens[at - 2].text == "Policy" {
            continue;
        }
        let mut start = at;
        while start > 0 {
            let before = &tokens[start - 1];
            if !before.literal && matches!(before.text, ";" | "{" | "}") {
                break;
            }
            start -= 1;
        }
        let end = if tokens.get(at + 1).is_some_and(|n| n.text == "(") {
            arch_support::group_end(&tokens, at + 1)
        } else {
            at + 1
        };
        out.push((t.line, arch_support::joined(&tokens[start..end])));
    }
    out
}

/// The sites found that no row names, and the rows that name no site.
fn typed_read_custom_findings(sources: &[Source], rows: &[(&str, &str, &str)]) -> Vec<String> {
    let mut refused = Vec::new();
    let mut seen = BTreeSet::new();
    for source in production(sources) {
        if source.path == "src/util/json.rs" {
            continue;
        }
        for (line, key) in typed_read_custom_sites(source) {
            match rows
                .iter()
                .position(|(file, k, _)| *file == source.path && *k == key)
            {
                Some(row) => {
                    seen.insert(row);
                }
                None => refused.push(format!(
                    "{}:{line}: a typed read's `custom` error no row of TYPED_READ_CUSTOM names \
                     (write a refused text as its length, never the text; then its row): {key}",
                    source.path
                )),
            }
        }
    }
    for (row, (file, key, _)) in rows.iter().enumerate() {
        if !seen.contains(&row) {
            refused.push(format!("TYPED_READ_CUSTOM names no site: {file} {key}"));
        }
    }
    refused
}

#[test]
fn every_custom_error_of_a_typed_read_is_a_row_and_writes_no_input_text_1671() {
    let sources = arch_support::sources();
    let refused = typed_read_custom_findings(&sources, TYPED_READ_CUSTOM);
    assert!(refused.is_empty(), "{}", refused.join("\n"));
    for (_, _, class) in TYPED_READ_CUSTOM {
        assert!(
            [NO_INPUT_TEXT, DECODER_CHARACTER].contains(class),
            "{class}"
        );
    }
    assert_eq!(TYPED_READ_CUSTOM.len(), 24);
}

#[test]
fn the_typed_read_rule_refuses_a_new_site_and_one_that_formats_its_input_1671() {
    let planted = |body: &str| Source {
        path: "src/wallet/types.rs".to_owned(),
        text: format!("fn visit_str<E: de::Error>(s: &str) -> R {{\n{body}\n}}\n"),
    };
    let row = [(
        "src/wallet/types.rs",
        "return Err ( E :: custom ( format ! ( \"a text of {}\" , s . len ( ) ) )",
        NO_INPUT_TEXT,
    )];
    let held = planted(r#"return Err(E::custom(format!("a text of {}", s.len())));"#);
    assert_eq!(
        typed_read_custom_findings(std::slice::from_ref(&held), &row),
        Vec::<String>::new()
    );
    for body in [
        r#"return Err(E::custom(format!("a text of {}", s)));"#,
        r#"return Err(E::custom(format!("got '{s}'")));"#,
        r#"return Err(E::custom(format!("a text of {}", s.len()))); let _ = Outpoint::from_string(s).map_err(E::custom);"#,
    ] {
        let found = typed_read_custom_findings(std::slice::from_ref(&planted(body)), &row);
        assert!(
            found
                .iter()
                .any(|f| f.contains("no row of TYPED_READ_CUSTOM")),
            "not refused: {body}"
        );
    }
}

// ---------------------------------------------------------------------------
// Class (D): a failure answer (#1671)
// ---------------------------------------------------------------------------

/// The names by which bytes or a status from outside become text under
/// `src/`: a row's function holds at least one.
const ANSWER_TEXT_READS: &[&str] = &["from_utf8_lossy", "canonical_reason", "ReasonPhrase"];

/// The one decision on an answer's text (`crate::util::debug_redact`'s
/// `AnswerText` and `withheld`) and the broadcasters' one
/// call of it over a failure (`broadcasters::answer_redacted`).
const ANSWER_TEXT_REDACTIONS: &[&str] = &["answer_redacted", "AnswerText", "withheld"];

/// A row's class: a failure answer, written as received within its bound.
const FAILURE_ANSWER: &str = "D";
/// A row's class: text read from outside that no error carries as an answer.
const NO_ANSWER_TEXT: &str = "no answer text in an error";

/// A (D) row's URL cell: the function calls the redaction itself.
const REDACTED_HERE: &str = "redacted here";
/// A (D) row's URL cell: the door named after it calls the redaction, in
/// the same file or, for the broadcasters' shared reader, in each of theirs.
const REDACTED_AT: &str = "redacted at ";
/// A cell the (D) rule once took (the request's URL holds no secret part),
/// refused since a client given by a caller can answer from another URL:
/// kept named so the rule's test plants it.
const NOTHING_TO_REDACT: &str = "nothing to redact: ";

/// Every function under `src/` that turns an answer's bytes or status into
/// text, or calls the redaction: (file, function, class, what it writes and
/// its bound in units, the request's URL in it). A new such function is
/// refused until it is a row.
const ANSWER_TEXT_SITES: &[(&str, &str, &str, &str, &str)] = &[
    ("src/auth/transports/http/unauthenticated.rs", "head", FAILURE_ANSWER, "decides once, from the URL given and the URL the answer came from, for the status line's phrase and the preview (`AnswerText::for_answer`) and writes neither itself; within the bounds of the two rows below", REDACTED_HERE),
    ("src/auth/transports/http/unauthenticated.rs", "status_description", FAILURE_ANSWER, "the status line's phrase of an unauthenticated answer; at most 128 UTF-16 units", REDACTED_HERE),
    ("src/auth/transports/http/unauthenticated.rs", "body_preview", FAILURE_ANSWER, "a preview of an unauthenticated answer's body; at most 512 UTF-16 units of its first 1,024 bytes, the redaction run on the whole text before any cut", REDACTED_HERE),
    ("src/transaction/broadcasters/request.rs", "submit", FAILURE_ANSWER, "decides once, from the URL given and the URL the answer came from, for every broadcaster's failure (`AnswerText::for_answer`), and hands the decision to the verdict; within the response cap in bytes", REDACTED_HERE),
    ("src/transaction/broadcasters/transport_fault.rs", "answered", FAILURE_ANSWER, "the body of an answer whose status is a fault of the way, as a broadcast failure's description; at most the broadcaster's response cap in bytes", REDACTED_HERE),
    ("src/transaction/broadcasters/arc.rs", "submit_to", FAILURE_ANSWER, "a non-2xx answer's detail or title and its extraInfo, as a failure's description and `more`; within the response cap in bytes", REDACTED_HERE),
    ("src/transaction/broadcasters/arc.rs", "arc_success_verdict", FAILURE_ANSWER, "hands the decision to the failure-set verdict; within the response cap in bytes", REDACTED_HERE),
    ("src/transaction/broadcasters/arc.rs", "arc_status_verdict", FAILURE_ANSWER, "hands the decision to `arc_failure`; within the response cap in bytes", REDACTED_HERE),
    ("src/transaction/broadcasters/arc.rs", "arc_failure", FAILURE_ANSWER, "a failure-set answer's status word and extraInfo, as a failure's description and `more`, and its status word (the failure's code) where the decision withholds only when it is one of ARC's fixed words; within the response cap in bytes", REDACTED_HERE),
    ("src/transaction/broadcasters/teranode.rs", "teranode_rejection", FAILURE_ANSWER, "a rejection's extraInfo, as a failure's description and `more`, and its status word (the failure's code) where the decision withholds only when it is one of the failure set's fixed words; within the response cap in bytes", REDACTED_HERE),
    ("src/transaction/broadcasters/teranode.rs", "teranode_verdict", FAILURE_ANSWER, "a non-success answer's body as a failure's description; at most the response cap in bytes", REDACTED_HERE),
    ("src/transaction/broadcasters/teranode.rs", "submit_to", FAILURE_ANSWER, "reads the body as text for the verdict; at most the response cap in bytes", "redacted at teranode_verdict"),
    ("src/transaction/broadcasters/whatsonchain.rs", "whatsonchain_verdict", FAILURE_ANSWER, "a non-success answer's body as a failure's description; at most the response cap in bytes", REDACTED_HERE),
    ("src/transaction/broadcasters/whatsonchain.rs", "submit_to", FAILURE_ANSWER, "reads the body as text for the verdict; at most the response cap in bytes", "redacted at whatsonchain_verdict"),
    ("src/util/idle_gap.rs", "shown", FAILURE_ANSWER, "decides for a storage answer from the URL given and the URL it came from (`AnswerText::for_answer`) and writes nothing itself; within the bounds of the uploader's rows", REDACTED_HERE),
    ("src/util/idle_gap.rs", "shown_with_public_query", FAILURE_ANSWER, "decides for a `findFile` answer, its query no secret part where it is `uhrpUrl=` and a UHRP URL `is_valid_url` accepts; within the bounds of the uploader's rows", REDACTED_HERE),
    ("src/storage/uploader_send.rs", "upload_file", FAILURE_ANSWER, "a refused upload's body; at most the uploader's response cap in bytes (1 MiB by default)", REDACTED_HERE),
    ("src/storage/uploader_send.rs", "answered_error", FAILURE_ANSWER, "the code and the description of a findFile, listUploads or renewFile answer that names an error; within the uploader's response cap in bytes", REDACTED_HERE),
    ("src/wallet/substrates/http_wire.rs", "exchange", FAILURE_ANSWER, "a wallet's non-success body, and a success's error frame through `error_frame_written`, decided from the URL given and the URL the answer came from; at most the wallet frame cap in bytes", REDACTED_HERE),
    ("src/wallet/substrates/http_wire.rs", "error_frame_written", FAILURE_ANSWER, "a success's error frame's message; at most the wallet frame cap in bytes", REDACTED_HERE),
    ("src/wallet/substrates/http_json/answer.rs", "refusal", FAILURE_ANSWER, "decides from the URL given and the URL the answer came from for a wallet's error body, read whole; at most the wallet frame cap in bytes", REDACTED_HERE),
    ("src/wallet/substrates/http_json/answer.rs", "classified", FAILURE_ANSWER, "a wallet's error body whole, as a detail; at most the wallet frame cap in bytes", REDACTED_HERE),
    ("src/wallet/substrates/http_json.rs", "wallet_error_from_body", FAILURE_ANSWER, "a wallet's error body's message or description member; at most the wallet frame cap in bytes", REDACTED_HERE),
    ("src/wallet/substrates/http_json.rs", "wallet_busy_from_response", FAILURE_ANSWER, "a busy answer's message or description member; at most the wallet frame cap in bytes", REDACTED_HERE),
    ("src/auth/transports/http/unauthenticated.rs", "header_text", NO_ANSWER_TEXT, "the content type, read to judge the preview and never written", ""),
    ("src/auth/transports/http/handshake.rs", "send_auth_message", NO_ANSWER_TEXT, "a body read as JSON, its refusal written as a length", ""),
    ("src/auth/utils/nonce.rs", "reference_key_id", NO_ANSWER_TEXT, "a key id made of this peer's own random bytes", ""),
];

/// The functions of `source` that hold a read or a redaction: (function,
/// whether it holds a read, whether it holds a redaction, first line). A
/// function is the nearest `fn <name>` before the token; the redaction's own
/// definitions are no site.
fn answer_text_sites(source: &Source) -> Vec<(String, bool, bool, usize)> {
    let tokens = source.tokens();
    let mut out: Vec<(String, bool, bool, usize)> = Vec::new();
    let mut function = "";
    for at in 0..tokens.len() {
        let t = &tokens[at];
        if t.literal {
            continue;
        }
        if at > 0 && tokens[at - 1].text == "fn" {
            // `fn(&str) -> bool`, a type, names no function.
            if t.text != "(" {
                function = t.text;
            }
            continue;
        }
        // A token outside any function (an import, a field's type) is no
        // site: what reads or writes an answer is a function.
        if function.is_empty() {
            continue;
        }
        let read = ANSWER_TEXT_READS.contains(&t.text);
        let redaction = ANSWER_TEXT_REDACTIONS.contains(&t.text);
        if !(read || redaction) || ANSWER_TEXT_REDACTIONS.contains(&function) {
            continue;
        }
        match out.iter_mut().find(|(name, ..)| name == function) {
            Some(site) => {
                site.1 |= read;
                site.2 |= redaction;
            }
            None => out.push((function.to_owned(), read, redaction, t.line)),
        }
    }
    out
}

/// The sites no row names, the rows that name no site, and the (D) rows
/// whose URL cell is not what the function does.
fn answer_text_findings(
    sources: &[Source],
    rows: &[(&str, &str, &str, &str, &str)],
) -> Vec<String> {
    let mut refused = Vec::new();
    let mut seen = BTreeSet::new();
    for source in production(sources) {
        if source.path == "src/util/debug_redact.rs" {
            continue;
        }
        for (function, _, redaction, line) in answer_text_sites(source) {
            let Some(row) = rows
                .iter()
                .position(|(file, name, ..)| *file == source.path && *name == function)
            else {
                refused.push(format!(
                    "{}:{line}: `{function}` reads an answer as text or redacts one and is no row \
                     of ANSWER_TEXT_SITES (a failure answer is class (D): bound it, decide its text with \
                     `debug_redact::AnswerText` from the request's URL, then its row)",
                    source.path
                ));
                continue;
            };
            seen.insert(row);
            let (file, _, class, bound, url) = rows[row];
            let here = |door: &str| {
                rows.iter().any(|(f, name, _, _, cell)| {
                    *name == door
                        && *cell == REDACTED_HERE
                        && (*f == file || file.ends_with("/transport_fault.rs"))
                })
            };
            let held = match class {
                FAILURE_ANSWER if bound.is_empty() => false,
                FAILURE_ANSWER if url == REDACTED_HERE => redaction,
                // A (D) site holds the decision or names the door that
                // does; no cell excuses one from it (#1671: a client given
                // by the caller can answer from a URL the site never chose).
                FAILURE_ANSWER => !redaction && url.strip_prefix(REDACTED_AT).is_some_and(here),
                NO_ANSWER_TEXT => !redaction && url.is_empty(),
                _ => false,
            };
            if !held {
                refused.push(format!(
                    "{}:{line}: the ANSWER_TEXT_SITES row of `{function}` does not say what it \
                     does with the request's URL (class {class}, `{url}`)",
                    source.path
                ));
            }
        }
    }
    for (row, (file, function, ..)) in rows.iter().enumerate() {
        if !seen.contains(&row) {
            refused.push(format!(
                "ANSWER_TEXT_SITES names no site: {file} {function}"
            ));
        }
    }
    refused
}

#[test]
fn every_answer_written_into_an_error_is_a_row_with_its_bound_1671() {
    let sources = arch_support::sources();
    let refused = answer_text_findings(&sources, ANSWER_TEXT_SITES);
    assert!(refused.is_empty(), "{}", refused.join("\n"));
    let failure_answers = ANSWER_TEXT_SITES
        .iter()
        .filter(|(_, _, class, ..)| *class == FAILURE_ANSWER)
        .count();
    assert_eq!(failure_answers, 24);
    assert_eq!(ANSWER_TEXT_SITES.len(), 27);
}

#[test]
fn the_answer_text_rule_refuses_a_new_site_and_a_row_that_misstates_its_url_1671() {
    let planted = |body: &str| Source {
        path: "src/storage/uploader_send.rs".to_owned(),
        text: format!(
            "fn upload_file(answer: &Answer, upload_url: &str) -> Error {{\n{body}\n}}\n"
        ),
    };
    let row = |url: &'static str| {
        [(
            "src/storage/uploader_send.rs",
            "upload_file",
            FAILURE_ANSWER,
            "a refused upload's body; at most the response cap in bytes",
            url,
        )]
    };
    let redacting = "let body = String::from_utf8_lossy(&answer.body); \
                     let shown = AnswerText::for_answer(upload_url, answer.url.as_str()); \
                     refuse(shown.of(&body))";
    let raw = "let body = String::from_utf8_lossy(&answer.body); refuse(body)";
    let findings = |body: &str, rows: &[(&str, &str, &str, &str, &str)]| {
        answer_text_findings(std::slice::from_ref(&planted(body)), rows)
    };
    assert_eq!(
        findings(redacting, &row(REDACTED_HERE)),
        Vec::<String>::new()
    );
    // A site no row names: a second function that reads an answer as text,
    // by each of the three names, and one that calls the redaction.
    for site in [
        "String::from_utf8_lossy(&answer.body)",
        "status.canonical_reason()",
        "response.extensions().get::<hyper::ext::ReasonPhrase>()",
        "AnswerText::for_answer(url, response.url().as_str()).of(text)",
    ] {
        let two = format!("{redacting}\n}}\nfn a_new_door(answer: &Answer) -> String {{\n{site}");
        let found = findings(&two, &row(REDACTED_HERE));
        assert!(
            found.len() == 1 && found[0].contains("`a_new_door` reads an answer as text"),
            "not refused: {site}: {found:?}"
        );
    }
    // A row that says the URL is redacted where the function redacts none,
    // one that names a door holding no redaction, one with no reason, one
    // with no bound, and one that calls a redacting function no answer text.
    for (body, rows) in [
        (raw, row(REDACTED_HERE)),
        (raw, row("redacted at broadcast")),
        (raw, row(NOTHING_TO_REDACT)),
        (
            redacting,
            [(
                "src/storage/uploader_send.rs",
                "upload_file",
                FAILURE_ANSWER,
                "",
                REDACTED_HERE,
            )],
        ),
        (
            redacting,
            [(
                "src/storage/uploader_send.rs",
                "upload_file",
                NO_ANSWER_TEXT,
                "a body",
                "",
            )],
        ),
    ] {
        let found = findings(body, &rows);
        assert!(
            found.len() == 1 && found[0].contains("does not say what it does"),
            "not refused: {body}: {found:?}"
        );
    }
    // No cell excuses a (D) site from the decision.
    let found = findings(raw, &row("nothing to redact: the URL is an origin"));
    assert!(
        found.len() == 1 && found[0].contains("does not say what it does"),
        "not refused: {found:?}"
    );
    // A row whose site is gone.
    let found = findings("refuse(answer.status)", &row(REDACTED_HERE));
    assert_eq!(
        found,
        ["ANSWER_TEXT_SITES names no site: src/storage/uploader_send.rs upload_file"]
    );
}

/// The calls of the decision's constructors under `src/` outside
/// `debug_redact.rs` whose arguments read no answer's URL (no `.url` among
/// their tokens): (file, line). The decision is taken where an answer is in
/// hand, from the URL given and the URL the answer came from (#1671).
fn decisions_without_the_answers_url(sources: &[Source]) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    for source in production(sources) {
        if source.path == "src/util/debug_redact.rs" {
            continue;
        }
        let tokens = source.tokens();
        for at in 0..tokens.len() {
            let t = &tokens[at];
            if t.literal || !matches!(t.text, "for_answer" | "for_answer_with_public_query") {
                continue;
            }
            let mut depth = 0usize;
            let mut reads = false;
            for i in at + 1..tokens.len() {
                match tokens[i].text {
                    "(" => depth += 1,
                    ")" if depth <= 1 => break,
                    ")" => depth -= 1,
                    "url" if tokens[i - 1].text == "." => reads = true,
                    _ => {}
                }
            }
            if !reads {
                out.push((source.path.clone(), t.line));
            }
        }
    }
    out
}

#[test]
fn every_answer_text_decision_reads_the_url_the_answer_came_from_1671() {
    let sources = arch_support::sources();
    let found = decisions_without_the_answers_url(&sources);
    assert!(
        found.is_empty(),
        "a decision on an answer's text taken without the URL the answer came from \
         (`AnswerText::for_answer(given, response.url().as_str())`): {found:?}"
    );
    // The rule refuses a decision from the URL given alone, twice over, and
    // one from a URL a site chose; it takes one from the answer's own.
    let planted = |body: &str| Source {
        path: "src/storage/uploader_send.rs".to_owned(),
        text: format!("fn door(response: &Response, url: &str) {{\n{body}\n}}\n"),
    };
    for body in [
        "let shown = AnswerText::for_answer(url, url);",
        "let shown = AnswerText::for_answer_with_public_query(url, &self.base_url, f);",
    ] {
        assert_eq!(
            decisions_without_the_answers_url(&[planted(body)]).len(),
            1,
            "not refused: {body}"
        );
    }
    for body in [
        "let shown = AnswerText::for_answer(url, response.url().as_str());",
        "let shown = AnswerText::for_answer(url, answer.url.as_str());",
    ] {
        assert!(
            decisions_without_the_answers_url(&[planted(body)]).is_empty(),
            "refused: {body}"
        );
    }
}

/// Every guarded name the header's lists make, one name a list entry: each
/// word of `SECRET_FIELD_WORDS` and `CONTENT_FIELDS` itself, each suffix
/// of `SECRET_FIELD_SUFFIXES` after `x`, each URL word after `a_`, each
/// content word after `raw_`.
fn every_guarded_name() -> Vec<String> {
    SECRET_FIELD_WORDS
        .iter()
        .chain(CONTENT_FIELDS)
        .map(|w| (*w).to_owned())
        .chain(SECRET_FIELD_SUFFIXES.iter().map(|s| format!("x{s}")))
        .chain(URL_WORDS.iter().map(|w| format!("a_{w}")))
        .chain(CONTENT_WORDS.iter().map(|w| format!("raw_{w}")))
        .collect()
}

/// THE MATRIX (#1671): every name of every list against every form the
/// header says is held, generated from the lists themselves, each refused,
/// so a list and a rule cannot disagree: a derived `Debug` over the name, a
/// hand-written `.field(..)` that names it by its label and one that names
/// it by its value, and a hand-written `Debug` of a type that holds it and
/// uses the formatter outside the chain.
#[test]
fn every_word_of_every_list_is_refused_in_every_form_1671() {
    let names = every_guarded_name();
    let mut cells = 0;
    let mut passed = Vec::new();
    for name in &names {
        let derived = format!("#[derive(Debug)]\npub struct T {{\n    pub {name}: u8,\n}}\n");
        let prelude = format!("pub struct T {{ pub n: u8, pub {name}: u8 }}");
        let forms = [
            ("derived", !findings(&derived).is_empty()),
            (
                "by label",
                !raw_names(&planted(
                    &prelude,
                    &format!(".field(\"{name}\", &self.n).finish()"),
                ))
                .is_empty(),
            ),
            (
                "by value",
                !raw_names(&planted(
                    &prelude,
                    &format!(".field(\"n\", &self.{name}).finish()"),
                ))
                .is_empty(),
            ),
            (
                "formatter outside the chain",
                !refused_forms(&planted_type(name, "write!(f, \"T\")")).is_empty(),
            ),
        ];
        for (form, refused) in forms {
            cells += 1;
            if !refused {
                passed.push(format!("{name}: {form}"));
            }
        }
    }
    assert!(passed.is_empty(), "passed: {passed:?}");
    assert_eq!(cells, names.len() * 4);
    assert_eq!(names.len(), 65);
}

/// The first of four forms the rule let through before it read one
/// predicate and tokens (#1671): a hand-written `.field` of a secret word
/// (`api_key`, `seed`), refused.
#[test]
fn a_hand_written_field_of_a_secret_word_is_refused_1671() {
    for word in ["api_key", "seed"] {
        let prelude = format!("pub struct T {{ pub {word}: String }}");
        let source = planted(
            &prelude,
            &format!(".field(\"{word}\", &self.{word}).finish()"),
        );
        assert_eq!(raw_names(&source), [word], "{word}");
    }
}

/// The second (#1671): the `Debug` of a type that holds a content field
/// and uses the formatter outside the chain, refused.
#[test]
fn a_content_holders_debug_outside_the_chain_is_refused_1671() {
    let content = planted_type("request_body", "write!(f, \"T\")");
    assert_eq!(refused_forms(&content).len(), 1);
}

/// The third (#1671): a derived type whose opening line ends in a comment
/// is read, its fields caught.
#[test]
fn a_derived_type_whose_opening_line_ends_in_a_comment_is_read_1671() {
    let commented = "#[derive(Debug)]\npub struct T { // a note\n    pub seed: u8,\n}\n";
    assert_eq!(
        findings(commented),
        [(2, "T".to_owned(), vec!["field `seed`".to_owned()])]
    );
}

/// The fourth (#1671): a `write!` or `writeln!` of a field of `self` by
/// `[..]` or `{..}`, refused as `(..)` is.
#[test]
fn a_write_by_any_delimiter_is_read_1671() {
    for call in [
        "write![f, \"{}\", self.body]",
        "writeln! {f, \"{}\", self.body}",
    ] {
        let source = Source {
            path: "planted.rs".to_owned(),
            text: format!(
                "impl std::fmt::Debug for T {{\n    \
                 fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{\n        \
                 {call}\n    }}\n}}\n"
            ),
        };
        assert_eq!(spaceless_field_writes(&source.tokens()).len(), 1, "{call}");
    }
}

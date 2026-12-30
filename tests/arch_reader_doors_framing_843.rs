//! FRAMING, held over every reader door found by signature (#843).
//!
//! The law (`docs/design/843-identity-and-framing.md`, section 2): a reader that takes a
//! whole buffer or a whole text consumes all of it or refuses; a reader of the front of a
//! longer input is a separate door, and says so.
//!
//! The doors are found by signature in `docs/public-surface.txt`, the checked-in text of
//! every item the sources declare `pub` (held to the sources on every pull request by
//! `.github/scripts/public_surface.py --check`), never
//! by a list of names alone:
//!
//! - a `pub fn` without a receiver that takes `&[u8]`, `&str` or a `&mut Reader` and
//!   returns `Self` or its own type, in or out of a `Result` or an `Option`;
//! - a `pub fn` without a receiver named `parse*`, `decode*`, `read_*`, `from_*`,
//!   `try_from*` or `new_from_*` that takes one of those, a `Vec<u8>` or a `String`;
//! - a method named `parse_*`, `decode*` or `read_*`;
//! - an implementation of `FromStr`, of `TryFrom` or `From` over borrowed bytes or text,
//!   of `TryFrom<Vec<u8>>` or `TryFrom<String>`, and a hand-written `Deserialize`.
//!
//! Each door found is a row of `ROWS` with its class, or the test fails and prints the
//! row to add; a row whose door is gone fails too. The classes:
//!
//! - **whole, probed**: `probes` below gives the door an input this crate's own writer
//!   made and the same input with one more byte or character; the door reads the first
//!   and refuses the second;
//! - **whole, tested**: the same, by the named test of another file (its name is looked
//!   for in that file);
//! - **whole, all value**: the input has no frame: every byte or character of it is the
//!   value (a script's bytes, a number's digits, a name compared whole), so nothing can
//!   follow it;
//! - **prefix**: the door reads the front of a longer input, and its signature says so:
//!   its name carries `reader` or `prefix`, it takes the cursor (`&mut Reader`), or it
//!   returns the count it read;
//! - **not a reader**: the signature matched and the door reads no frame (it keeps a URL,
//!   seeds a generator, looks a name up).
//!
//! A method of a type whose name ends in `Reader` that is named `read_*` is a prefix door
//! by its type's name and needs no row.
//!
//! What this does not see, stated: a door that reads a frame on its way to another answer
//! and matches no signature above (a decryption, a verification) is a row only where
//! `BY_NAME` lists it; a derived `Deserialize` is the format reader's framing
//! (`serde_json::from_str` and `from_slice` refuse a character after the value), as a
//! hand-written one is; a value inside a length-prefixed field of a frame is its own
//! reader's matter, not the outer door's plus-one-byte probe; and a `pub` function of a
//! private module is found and classed whether or not a caller can reach it. A row's class
//! is its builder's word: a prefix door classed `AllValue` or `NotAReader` passes every test
//! here, and only the moved `CLASS_COUNTS` line in the diff shows it to a reviewer.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)] // Source reads and probes are test assertions.

mod arch_support;

use std::collections::{BTreeMap, BTreeSet};

const SURFACE: &str = "docs/public-surface.txt";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// Whole: a probe of this file shows the refusal of one more byte or character.
    Probed,
    /// Whole: the named test of the named file shows it.
    Tested(&'static str, &'static str),
    /// Whole: every byte or character of the input is the value.
    AllValue(&'static str),
    /// A prefix door; its signature says so.
    Prefix,
    /// The signature matched; the door reads no frame.
    NotAReader(&'static str),
}
use Class::{AllValue, NotAReader, Prefix, Probed, Tested};

const DIGITS: &str =
    "every character of the text is a digit of the value or is dropped by the door's \
     stated rule (white space in base64); none is left unread";
const BYTES: &str = "every byte is a byte of the value: a number or a script has no frame";
const NAME: &str = "the whole text is compared with a table of names";
const SERDE: &str = "reads one value from serde's deserializer; the buffer's frame is the format \
     reader's, which refuses a character after the value";
const URL: &str = "keeps the text as a URL, a host or a key for later use";
const SEED: &str = "takes the bytes as key material or a seed, whatever their length";
const HOLDS: &str = "holds the bytes or text as given for a later reader";
const TYPED: &str = "builds from typed values; the text it takes is a name or a label";
const FIELDS: &str = "takes fields a script reader already cut; their count is checked";
const LIST: &str = "splits the whole text at its separators; every part is read or dropped by rule";

const HTTP: &str = "tests/auth_http_trailing_bytes_843.rs";
const TX840: &str = "tests/transaction_trailing_data_840.rs";

/// Every reader door found by signature: its file, its owner and name, its class.
const ROWS: &[(&str, &str, Class)] = &[
    (
        "auth/certificates/certificate.rs",
        "Certificate::from_binary",
        Probed,
    ),
    (
        "auth/certificates/certificate_json.rs",
        "impl<'de> Deserialize<'de> for Certificate",
        AllValue(SERDE),
    ),
    (
        "auth/certificates/certificate_type.rs",
        "CertificateType::from_base64",
        AllValue(DIGITS),
    ),
    (
        "auth/certificates/certificate_type.rs",
        "CertificateType::from_bytes",
        AllValue("every byte is a byte of the type, 1 to 128 of them"),
    ),
    (
        "auth/certificates/master.rs",
        "MasterCertificate::issue_for_subject",
        NotAReader(TYPED),
    ),
    (
        "auth/clients/auth_fetch.rs",
        "AuthFetch::with_transport_factory",
        NotAReader(TYPED),
    ),
    (
        "auth/clients/payment.rs",
        "parse_known_txids_header",
        AllValue(LIST),
    ),
    (
        "auth/clients/response.rs",
        "Response::from_authenticated_payload",
        Probed,
    ),
    (
        "auth/utils/payment_transport_reader.rs",
        "parse_multipart_payment",
        Probed,
    ),
    (
        "auth/transports/http/payload.rs",
        "HttpRequest::from_payload",
        Tested(HTTP, "an_http_request_refuses_a_trailing_byte_843"),
    ),
    (
        "auth/transports/http/payload.rs",
        "HttpResponse::from_payload",
        Tested(HTTP, "an_http_response_refuses_a_trailing_byte_843"),
    ),
    (
        "auth/transports/http.rs",
        "SimplifiedFetchTransport::new",
        NotAReader(URL),
    ),
    (
        "auth/transports/http/client.rs",
        "SimplifiedFetchTransport::with_client",
        NotAReader(URL),
    ),
    (
        "auth/transports/socketio/codec.rs",
        "EngineIoPacket::decode",
        AllValue("the type character, then every character after it is the packet's text"),
    ),
    (
        "auth/transports/socketio/codec.rs",
        "SocketIoPacket::decode",
        Probed,
    ),
    (
        "auth/transports/socketio/codec.rs",
        "decode_event_args_text",
        Probed,
    ),
    (
        "auth/transports/socketio/codec.rs",
        "decode_polling_batch",
        AllValue(LIST),
    ),
    (
        "auth/transports/socketio/codec.rs",
        "impl<'de> serde::Deserialize<'de> for DispatchHead",
        AllValue(SERDE),
    ),
    (
        "auth/transports/socketio/codec.rs",
        "impl<'de> serde::Deserialize<'de> for Strict",
        AllValue(SERDE),
    ),
    (
        "auth/transports/socketio/mod.rs",
        "parse_app_event_payload",
        Probed,
    ),
    (
        "auth/transports/websocket_transport.rs",
        "WebSocketTransport::read_deadline_secs",
        NotAReader("a getter of the configured read deadline"),
    ),
    ("auth/types.rs", "MessageType::from_str", AllValue(NAME)),
    (
        "auth/types.rs",
        "impl<'de> Deserialize<'de> for AuthMessage",
        AllValue(SERDE),
    ),
    ("block/header.rs", "BlockHeader::from_binary", Probed),
    ("block/header.rs", "BlockHeader::from_hex", Probed),
    ("block/header.rs", "BlockHeader::from_reader", Prefix),
    ("block/work.rs", "ChainWork::from_hex", Probed),
    ("compat/base58.rs", "decode", AllValue(DIGITS)),
    ("compat/bip32.rs", "ExtendedKey::from_string", Probed),
    (
        "compat/bip32.rs",
        "ExtendedKey::new_master",
        NotAReader(SEED),
    ),
    ("compat/bip39/mnemonic.rs", "Mnemonic::from_binary", Probed),
    (
        "compat/bip39/mnemonic.rs",
        "Mnemonic::from_entropy",
        NotAReader(SEED),
    ),
    (
        "compat/bip39/mnemonic.rs",
        "Mnemonic::from_entropy_with_language",
        NotAReader(SEED),
    ),
    ("compat/bip39/mnemonic.rs", "Mnemonic::from_phrase", Probed),
    (
        "compat/bip39/mnemonic.rs",
        "Mnemonic::from_phrase_with_language",
        Probed,
    ),
    (
        "error/wallet_refusal.rs",
        "WalletRefusalClass::from_name",
        AllValue(NAME),
    ),
    (
        "identity/client_record_lenient.rs",
        "impl<'de> Deserialize<'de> for Wtf8",
        AllValue(SERDE),
    ),
    (
        "identity/types.rs",
        "DisplayableIdentity::from_key",
        NotAReader(HOLDS),
    ),
    (
        "identity/types.rs",
        "KnownCertificateType::from_type_id",
        AllValue(NAME),
    ),
    (
        "overlay/facilitators/answer_body.rs",
        "impl<'de> Deserialize<'de> for Checked",
        AllValue(SERDE),
    ),
    (
        "overlay/facilitators/answer_body.rs",
        "impl<'de> Deserialize<'de> for IgnoredKey",
        AllValue(SERDE),
    ),
    (
        "overlay/facilitators/answer_body.rs",
        "impl<'de> Deserialize<'de> for Key",
        AllValue(SERDE),
    ),
    (
        "overlay/facilitators/answer_body.rs",
        "impl<'de> Deserialize<'de> for OutputsMember",
        AllValue(SERDE),
    ),
    (
        "overlay/facilitators/answer_body.rs",
        "impl<'de> Deserialize<'de> for Shape",
        AllValue(SERDE),
    ),
    (
        "overlay/facilitators/answer_body.rs",
        "impl<'de> Deserialize<'de> for TypeMember",
        AllValue(SERDE),
    ),
    ("overlay/types.rs", "Protocol::parse", AllValue(NAME)),
    (
        "primitives/bignum.rs",
        "BigNumber::from_bytes_be",
        AllValue(BYTES),
    ),
    (
        "primitives/bignum.rs",
        "BigNumber::from_bytes_le",
        AllValue(BYTES),
    ),
    (
        "primitives/bignum.rs",
        "BigNumber::from_dec_str",
        AllValue(DIGITS),
    ),
    (
        "primitives/bignum.rs",
        "BigNumber::from_hex",
        AllValue(DIGITS),
    ),
    (
        "primitives/bignum.rs",
        "BigNumber::from_signed_bytes_be",
        AllValue(BYTES),
    ),
    (
        "primitives/bsv/polynomial.rs",
        "PointInFiniteField::from_string",
        Probed,
    ),
    (
        "primitives/bsv/shamir.rs",
        "KeyShares::from_backup_format",
        AllValue("every share of the list is read, the whole set and past the threshold"),
    ),
    ("primitives/bsv/sighash.rs", "parse_transaction", Probed),
    (
        "primitives/bsv/tx_signature.rs",
        "TransactionSignature::from_checksig_format",
        Probed,
    ),
    ("primitives/drbg.rs", "HmacDrbg::new", NotAReader(SEED)),
    (
        "primitives/drbg.rs",
        "HmacDrbg::new_with_hash",
        NotAReader(SEED),
    ),
    (
        "primitives/ec/private_key.rs",
        "PrivateKey::from_bytes",
        Probed,
    ),
    (
        "primitives/ec/private_key.rs",
        "PrivateKey::from_hex",
        Probed,
    ),
    (
        "primitives/ec/private_key.rs",
        "PrivateKey::from_wif",
        Probed,
    ),
    (
        "primitives/ec/public_key.rs",
        "PublicKey::from_bytes",
        Probed,
    ),
    ("primitives/ec/public_key.rs", "PublicKey::from_hex", Probed),
    (
        "primitives/ec/public_key.rs",
        "impl<'de> serde::Deserialize<'de> for PublicKey",
        AllValue(SERDE),
    ),
    (
        "primitives/ec/signature.rs",
        "Signature::from_compact_slice",
        Probed,
    ),
    ("primitives/ec/signature.rs", "Signature::from_der", Probed),
    ("primitives/encoding.rs", "from_base58", AllValue(DIGITS)),
    ("primitives/encoding.rs", "from_base58_check", Probed),
    (
        "primitives/encoding.rs",
        "from_base58_check_with_prefix_length",
        Probed,
    ),
    ("primitives/encoding.rs", "from_base64", AllValue(DIGITS)),
    ("primitives/encoding.rs", "from_hex", AllValue(DIGITS)),
    (
        "primitives/encoding.rs",
        "from_utf8_bytes",
        AllValue("every byte is a byte of the text"),
    ),
    (
        "primitives/encoding/reader.rs",
        "Reader::new",
        NotAReader("opens the cursor the prefix doors read from"),
    ),
    ("primitives/encoding/writer.rs", "from_var_int", Prefix),
    ("primitives/p256.rs", "P256PrivateKey::from_bytes", Probed),
    ("primitives/p256.rs", "P256PrivateKey::from_hex", Probed),
    ("primitives/p256.rs", "P256PublicKey::from_bytes", Probed),
    ("primitives/p256.rs", "P256PublicKey::from_hex", Probed),
    (
        "primitives/p256.rs",
        "P256Signature::from_compact_slice",
        Probed,
    ),
    ("primitives/p256.rs", "P256Signature::from_der", Probed),
    (
        "primitives/symmetric.rs",
        "SymmetricKey::from_bytes",
        Probed,
    ),
    ("primitives/u256.rs", "U256::from_hex", Probed),
    (
        "registry/types/definitions.rs",
        "BasketDefinitionData::from_pushdrop_fields",
        NotAReader(FIELDS),
    ),
    (
        "registry/types/definitions.rs",
        "CertificateDefinitionData::from_pushdrop_fields",
        NotAReader(FIELDS),
    ),
    (
        "registry/types.rs",
        "DefinitionType::try_from_str",
        AllValue(NAME),
    ),
    (
        "registry/types/definitions.rs",
        "ProtocolDefinitionData::from_pushdrop_fields",
        NotAReader(FIELDS),
    ),
    (
        "registry/types.rs",
        "impl std::str::FromStr for DefinitionType",
        AllValue(NAME),
    ),
    (
        "script/address.rs",
        "Address::new_from_public_key_hash",
        Probed,
    ),
    ("script/address.rs", "Address::new_from_string", Probed),
    ("script/address.rs", "impl FromStr for Address", Probed),
    ("script/bip276.rs", "decode_bip276", Probed),
    ("script/flags.rs", "ScriptFlags::from_names", AllValue(NAME)),
    (
        "script/locking_script.rs",
        "LockingScript::from_asm",
        AllValue("every token of the text is an opcode or a push of the script"),
    ),
    (
        "script/locking_script.rs",
        "LockingScript::from_binary",
        AllValue(BYTES),
    ),
    (
        "script/locking_script.rs",
        "LockingScript::from_hex",
        AllValue(BYTES),
    ),
    ("script/script.rs", "Script::from_binary", AllValue(BYTES)),
    ("script/script.rs", "Script::from_hex", AllValue(BYTES)),
    (
        "script/script_asm.rs",
        "Script::from_asm",
        AllValue("every token of the text is an opcode or a push of the script"),
    ),
    (
        "script/script_num.rs",
        "ScriptNum::from_bytes",
        AllValue(BYTES),
    ),
    (
        "script/spend/program.rs",
        "read_in_place_agree_for_test",
        AllValue(BYTES),
    ),
    (
        "script/spend/program.rs",
        "read_in_place_run_for_test",
        AllValue(BYTES),
    ),
    (
        "script/template.rs",
        "SigningContext::new",
        NotAReader(HOLDS),
    ),
    (
        "script/unlocking_script.rs",
        "UnlockingScript::from_asm",
        AllValue("every token of the text is an opcode or a push of the script"),
    ),
    (
        "script/unlocking_script.rs",
        "UnlockingScript::from_binary",
        AllValue(BYTES),
    ),
    (
        "script/unlocking_script.rs",
        "UnlockingScript::from_hex",
        AllValue(BYTES),
    ),
    (
        "storage/upload_headers.rs",
        "impl<'de> Deserialize<'de> for RequiredHeaders",
        AllValue(SERDE),
    ),
    ("transaction/beef/inherent.rs", "Beef::from_binary", Probed),
    ("transaction/beef/inherent.rs", "Beef::from_hex", Probed),
    ("transaction/beef/inherent.rs", "Beef::from_reader", Prefix),
    (
        "transaction/beef/link.rs",
        "Transaction::from_beef_with_budget",
        Probed,
    ),
    (
        "transaction/beef/parse_budget.rs",
        "Beef::from_binary_with_parse_budget",
        Probed,
    ),
    (
        "transaction/beef/parse_budget.rs",
        "MerklePath::from_binary_with_parse_budget",
        Probed,
    ),
    (
        "transaction/beef/parse_budget.rs",
        "Transaction::from_atomic_beef_with_parse_budget",
        Probed,
    ),
    (
        "transaction/beef/parse_budget.rs",
        "Transaction::from_beef_subject_with_budget",
        Probed,
    ),
    (
        "transaction/beef/parse_budget.rs",
        "Transaction::from_beef_with_parse_budget",
        Probed,
    ),
    (
        "transaction/beef/parse_budget.rs",
        "Transaction::from_beef_with_limits_and_parse_budget",
        Probed,
    ),
    (
        "transaction/beef/parse_budget.rs",
        "Transaction::from_binary_with_parse_budget",
        Probed,
    ),
    (
        "transaction/beef_stream/cursor.rs",
        "Cursor::from_binary",
        Probed,
    ),
    ("transaction/beef_tx.rs", "BeefTx::from_raw_tx", Probed),
    ("transaction/beef_tx.rs", "BeefTx::from_reader", Prefix),
    (
        "transaction/broadcasters/arc.rs",
        "ArcBroadcaster::new",
        NotAReader(URL),
    ),
    (
        "transaction/broadcasters/teranode.rs",
        "TeranodeBroadcaster::new",
        NotAReader(URL),
    ),
    (
        "transaction/broadcasters/whatsonchain.rs",
        "WhatsOnChainBroadcaster::with_base_url",
        NotAReader(URL),
    ),
    (
        "transaction/chain_trackers/block_headers_service.rs",
        "BlockHeadersServiceTracker::with_url",
        NotAReader(URL),
    ),
    (
        "transaction/chain_trackers/whatsonchain.rs",
        "WhatsOnChainTracker::with_base_url",
        NotAReader(URL),
    ),
    (
        "transaction/fee_models/live_policy.rs",
        "LivePolicy::with_url",
        NotAReader(URL),
    ),
    ("transaction/merkle_node.rs", "MerkleHash::from_hex", Probed),
    (
        "transaction/merkle_node.rs",
        "impl FromStr for MerkleHash",
        Probed,
    ),
    (
        "transaction/merkle_path.rs",
        "MerklePath::from_binary",
        Probed,
    ),
    ("transaction/merkle_path.rs", "MerklePath::from_hex", Probed),
    (
        "transaction/merkle_path.rs",
        "MerklePath::from_reader",
        Prefix,
    ),
    (
        "transaction/judge.rs",
        "SpendingTransaction::from_plain_or_extended",
        Tested(
            "tests/judge_against_coins_1848.rs",
            "the_extended_marker_is_all_six_bytes_1848",
        ),
    ),
    (
        "transaction/spending.rs",
        "SpendingTransaction::from_bytes",
        Probed,
    ),
    (
        "transaction/spending_ref.rs",
        "SpendingTransactionRef::from_bytes",
        Probed,
    ),
    (
        "transaction/transaction/beef_doors.rs",
        "Transaction::from_atomic_beef",
        Probed,
    ),
    (
        "transaction/transaction/beef_doors.rs",
        "Transaction::from_atomic_beef_with_limits",
        Probed,
    ),
    (
        "transaction/transaction/beef_doors.rs",
        "Transaction::from_beef",
        Probed,
    ),
    (
        "transaction/transaction/beef_doors.rs",
        "Transaction::from_beef_subject",
        Probed,
    ),
    (
        "transaction/transaction/beef_doors.rs",
        "Transaction::from_beef_with_limits",
        Probed,
    ),
    (
        "transaction/transaction/reader.rs",
        "Transaction::from_binary",
        Probed,
    ),
    (
        "transaction/transaction/reader.rs",
        "Transaction::from_ef",
        Probed,
    ),
    (
        "transaction/transaction/reader.rs",
        "Transaction::from_hex",
        Probed,
    ),
    (
        "transaction/transaction/reader.rs",
        "Transaction::from_hex_ef",
        Probed,
    ),
    (
        "transaction/transaction/reader.rs",
        "Transaction::from_reader",
        Prefix,
    ),
    (
        "transaction/transaction/reader.rs",
        "Transaction::parse_script_offsets",
        Tested(
            TX840,
            "script_offsets_refuse_bytes_after_the_lock_time_and_a_missing_lock_time_840",
        ),
    ),
    ("transaction/tx_json.rs", "Transaction::from_json", Probed),
    ("transaction/txid.rs", "Txid::from_hex", Probed),
    ("transaction/txid.rs", "impl FromStr for Txid", Probed),
    ("wallet/types/basic.rs", "Counterparty::from_hex", Probed),
    ("wallet/types.rs", "Outpoint::from_string", Probed),
    (
        "wallet/types/basic.rs",
        "Protocol::from_tuple",
        NotAReader(TYPED),
    ),
    (
        "wallet/types/modes.rs",
        "impl std::str::FromStr for OutputInclude",
        AllValue(NAME),
    ),
    (
        "wallet/types/modes.rs",
        "impl std::str::FromStr for QueryMode",
        AllValue(NAME),
    ),
    (
        "wallet/types.rs",
        "impl<'de> Deserialize<'de> for Outpoint",
        AllValue(SERDE),
    ),
    (
        "wallet/types/internalize_output.rs",
        "impl<'de> Deserialize<'de> for InternalizeOutput",
        AllValue(SERDE),
    ),
    (
        "wallet/substrates/byte_fields.rs",
        "impl<'de> Deserialize<'de> for Element",
        AllValue(SERDE),
    ),
    (
        "wallet/types/json_forms.rs",
        "impl<'de, const FIELD: bool> Deserialize<'de> for Bytes<FIELD>",
        AllValue(SERDE),
    ),
    (
        "wallet/types/json_forms.rs",
        "impl<'de> Deserialize<'de> for KeyringRevealer",
        AllValue(SERDE),
    ),
    ("wallet/validation.rs", "parse_wallet_outpoint", Probed),
    (
        "wallet/wire/reader.rs",
        "WireReader::new",
        NotAReader("opens the wire's cursor; the type is `#[doc(hidden)]`"),
    ),
];

/// Doors that read a frame on their way to another answer, which no signature above
/// finds: listed by name, each looked for in the surface, each a row like the rest.
const BY_NAME: &[(&str, &str, Class)] = &[
    (
        "primitives/bsv/sighash.rs",
        "compute_sighash_from_raw",
        Probed,
    ),
    ("transaction/spending.rs", "verify_input", Probed),
    ("messages/signed.rs", "verify", Probed),
    ("messages/encrypted.rs", "decrypt", Probed),
    ("compat/ecies.rs", "electrum_decrypt", Probed),
    ("compat/ecies.rs", "bitcore_decrypt", Probed),
    ("wallet/wire/processor.rs", "process_message", Probed),
    ("primitives/symmetric.rs", "decrypt", Probed),
    ("compat/ecies.rs", "decrypt_single", Probed),
    ("compat/ecies.rs", "decrypt_single_base64", Probed),
    ("compat/ecies.rs", "decrypt_shared_base64", Probed),
    ("compat/bsm.rs", "verify_message", Probed),
    ("compat/bsm.rs", "recover_public_key_from_signature", Probed),
    ("compat/bsm.rs", "verify_message_der", Probed),
];

/// One door of the surface, as the signature rule reads it.
#[derive(Debug)]
struct Door {
    file: String,
    name: String,
    /// The parameters' text (empty for an implementation's head).
    params: String,
    /// The return type's text.
    returns: String,
    /// Whether a `&self`, `&mut self` or `self` receiver opens the parameters.
    method: bool,
}

/// The name of the type an `impl` container is for (`impl<'a> Reader<'a>` is `Reader`).
fn owner_of(container: &str) -> Option<String> {
    // the last `impl` that is a word: `SimplifiedFetchTransport` holds the letters too
    let at = container
        .match_indices("impl")
        .map(|(at, _)| at)
        .filter(|at| {
            let before = container[..*at].chars().next_back();
            let after = container[at + 4..].chars().next();
            !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                && matches!(after, Some('<' | ' '))
        });
    let at = at.last()?;
    let mut rest = &container[at + 4..];
    if rest.starts_with('<') {
        let mut depth = 0usize;
        let mut end = 0;
        for (i, c) in rest.char_indices() {
            match c {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        rest = &rest[end..];
    }
    let name: String = rest
        .trim_start()
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

/// A function line's name, parameters and return type.
fn function_parts(item: &str) -> Option<(String, String, String)> {
    let mut rest = item.strip_prefix("pub ")?;
    for word in ["const ", "async ", "unsafe "] {
        rest = rest.strip_prefix(word).unwrap_or(rest);
    }
    let rest = rest.strip_prefix("fn ")?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    let mut i = name.len();
    let bytes = rest.as_bytes();
    if bytes.get(i) == Some(&b'<') {
        let mut depth = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'<' => depth += 1,
                b'>' if bytes[i - 1] != b'-' => {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    if bytes.get(i) != Some(&b'(') {
        return None;
    }
    let open = i;
    let mut depth = 0usize;
    let mut close = open;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    close = i;
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }
    let params = rest[open + 1..close].to_string();
    let after = rest[close + 1..].trim_start();
    let returns = after
        .strip_prefix("-> ")
        .map(|r| r.split(" where ").next().unwrap_or(r).to_string())
        .unwrap_or_default();
    Some((name, params, returns))
}

/// The text without lifetimes (`&'a [u8]` reads `&[u8]`).
fn without_lifetimes(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\'' {
            while chars
                .peek()
                .is_some_and(|n| n.is_alphanumeric() || *n == '_')
            {
                chars.next();
            }
            if chars.peek() == Some(&' ') {
                chars.next();
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn has_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
            && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
    })
}

fn reader_name(name: &str) -> bool {
    ["parse", "decode", "read", "from", "try_from", "new_from"]
        .iter()
        .any(|stem| {
            name.strip_prefix(stem)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('_'))
        })
}

/// The doors of the surface, by the header's signature rule, and the count of cursor
/// methods (`read_*` of a `..Reader` type), which are prefix doors by their type's name.
fn doors(surface: &str) -> (Vec<Door>, usize) {
    let mut found = Vec::new();
    let mut cursor_methods = 0;
    for line in surface
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cells: Vec<&str> = line.split('\t').collect();
        assert_eq!(
            cells.len(),
            4,
            "{SURFACE}: a line of other than four cells: {line}"
        );
        let (file, container, item) = (cells[0], cells[1], cells[3]);
        if item.starts_with("impl") {
            let reads = item.contains("FromStr for ")
                || item.contains("TryFrom<&")
                || item.contains("TryFrom<Vec<u8>>")
                || item.contains("TryFrom<String>")
                || item.contains("From<&str>")
                || item.contains("From<&[u8]>")
                || item.contains("Deserialize<'de> for ");
            if reads {
                found.push(Door {
                    file: file.to_string(),
                    name: item.split(" where ").next().unwrap_or(item).to_string(),
                    params: String::new(),
                    returns: String::new(),
                    method: false,
                });
            }
            continue;
        }
        let Some((name, params, returns)) = function_parts(item) else {
            continue;
        };
        let owner = owner_of(container);
        let plain = without_lifetimes(&params);
        let first = plain.split(',').next().unwrap_or("").trim();
        let method = matches!(first, "self" | "&self" | "&mut self" | "mut self");
        let borrowed = plain.contains("&[u8]")
            || has_word(&plain.replace("&str", " BORROWED_TEXT "), "BORROWED_TEXT")
            || plain.contains("&mut Reader")
            || plain.contains("&mut WireReader")
            // a cursor's own `impl` writes its name `Self` (`use_self` is denied)
            || (plain.contains("&mut Self")
                && matches!(owner.as_deref(), Some("Reader" | "WireReader")));
        let taken = plain.contains("Vec<u8>") || has_word(&plain, "String");
        let own_type =
            has_word(&returns, "Self") || owner.as_deref().is_some_and(|o| has_word(&returns, o));
        let stem_method = ["parse_", "decode", "read_"]
            .iter()
            .any(|s| name.starts_with(s));
        let full = match &owner {
            Some(owner) => format!("{owner}::{name}"),
            None => name.clone(),
        };
        if method {
            if stem_method {
                if owner.as_deref().is_some_and(|o| o.ends_with("Reader"))
                    && name.starts_with("read_")
                {
                    cursor_methods += 1;
                } else {
                    found.push(Door {
                        file: file.to_string(),
                        name: full,
                        params,
                        returns,
                        method,
                    });
                }
            }
        } else if (borrowed && (own_type || reader_name(&name))) || (taken && reader_name(&name)) {
            found.push(Door {
                file: file.to_string(),
                name: full,
                params,
                returns,
                method,
            });
        }
    }
    (found, cursor_methods)
}

fn rows() -> BTreeMap<(&'static str, &'static str), Class> {
    let mut map = BTreeMap::new();
    for (file, name, class) in ROWS.iter().chain(BY_NAME) {
        assert!(
            map.insert((*file, *name), *class).is_none(),
            "the row `{file}` `{name}` is written twice"
        );
    }
    map
}

#[test]
fn every_reader_door_found_by_signature_has_a_framing_row_843() {
    let surface = arch_support::read(SURFACE);
    let (found, cursor_methods) = doors(&surface);
    let rows = rows();
    let keys: BTreeSet<(String, String)> = found
        .iter()
        .map(|d| (d.file.clone(), d.name.clone()))
        .collect();

    let mut refusals = Vec::new();
    for door in &found {
        if !rows.contains_key(&(door.file.as_str(), door.name.as_str())) {
            refusals.push(format!(
                "a reader door with no framing row: add `(\"{}\", \"{}\", <class>)` to ROWS of \
                 tests/arch_reader_doors_framing_843.rs, `Probed` with a probe for a door that \
                 refuses a byte after its frame, `Prefix` only for a door whose name says it \
                 reads the front of a longer input",
                door.file, door.name
            ));
        }
    }
    for (file, name, _) in ROWS {
        if !keys.contains(&((*file).to_string(), (*name).to_string())) {
            refusals.push(format!(
                "the row `{file}` `{name}` names no door the signature rule finds: remove it"
            ));
        }
    }
    for (file, name, _) in BY_NAME {
        let listed = surface.lines().any(|l| {
            let cells: Vec<&str> = l.split('\t').collect();
            cells.len() == 4
                && cells[0] == *file
                && function_parts(cells[3]).is_some_and(|(n, _, _)| n == *name)
        });
        if !listed {
            refusals.push(format!(
                "the BY_NAME row `{file}` `{name}` names no public function"
            ));
        }
        if keys.contains(&((*file).to_string(), (*name).to_string())) {
            refusals.push(format!(
                "the BY_NAME row `{file}` `{name}` is found by signature: move it to ROWS"
            ));
        }
    }
    assert!(
        refusals.is_empty(),
        "{} refusals:\n{}",
        refusals.len(),
        refusals.join("\n")
    );
    // the rule finds something: a rule that found nothing would pass every tree
    assert!(
        found.len() >= 100,
        "the signature rule found {} doors",
        found.len()
    );
    assert!(
        cursor_methods >= 40,
        "the cursor's `read_*` methods found: {cursor_methods}"
    );
}

/// A prefix door says so in its signature: its name, the cursor it takes, or the count
/// it returns. `from_var_int` is the one door that says it by its return alone.
#[test]
fn every_prefix_door_says_so_in_its_signature_843() {
    let surface = arch_support::read(SURFACE);
    let (found, _) = doors(&surface);
    let rows = rows();
    let mut refusals = Vec::new();
    let mut prefix = 0;
    for door in &found {
        if rows.get(&(door.file.as_str(), door.name.as_str())) != Some(&Prefix) {
            continue;
        }
        prefix += 1;
        let last = door.name.rsplit("::").next().unwrap_or(&door.name);
        let by_name = last.contains("reader") || last.contains("prefix");
        let by_cursor = without_lifetimes(&door.params).contains("&mut Reader");
        let by_count = door.returns.contains(", usize)");
        if !(by_name || by_cursor || by_count) {
            refusals.push(format!(
                "`{}` `{}` is classed a prefix door and nothing in its signature says so",
                door.file, door.name
            ));
        }
        if door.method {
            refusals.push(format!(
                "`{}` `{}`: a prefix row for a method",
                door.file, door.name
            ));
        }
    }
    assert!(refusals.is_empty(), "{}", refusals.join("\n"));
    assert_eq!(
        prefix, PREFIX_DOORS,
        "the prefix doors; a new one is a decision, read it"
    );
    // and a door named for a reader is a prefix door, never a whole one
    for door in &found {
        let last = door.name.rsplit("::").next().unwrap_or(&door.name);
        if last == "from_reader" {
            assert_eq!(
                rows.get(&(door.file.as_str(), door.name.as_str())),
                Some(&Prefix),
                "`{}` `{}` is named for a reader",
                door.file,
                door.name
            );
        }
    }
}

/// The prefix doors of the crate, counted: six today.
const PREFIX_DOORS: usize = 6;

#[test]
fn every_tested_row_names_a_test_that_exists_843() {
    let mut refusals = Vec::new();
    for (file, name, class) in ROWS.iter().chain(BY_NAME) {
        if let Tested(test_file, test) = class {
            let text = arch_support::read(test_file);
            if !text.contains(&format!("fn {test}()")) {
                refusals.push(format!(
                    "`{file}` `{name}`: no `fn {test}()` in {test_file}"
                ));
            }
        }
    }
    assert!(refusals.is_empty(), "{}", refusals.join("\n"));
}

/// The rule's own readings, on lines written here: a door of each kind is found, and a
/// line that is no door is not.
#[test]
fn the_signature_rule_finds_each_kind_of_door_843() {
    let surface = [
        "a.rs\timpl Thing\t\tpub fn from_binary(bin: &[u8]) -> Result<Self>",
        "a.rs\timpl Thing\t\tpub fn from_text(text: &'a str) -> Option<Thing>",
        "a.rs\timpl SimplifiedThing\t\tpub fn open(bytes: &[u8]) -> Result<Self, Error>",
        "a.rs\timpl Thing\t\tpub fn from_owned(bytes: Vec<u8>) -> Result<Other>",
        "a.rs\t\t\tpub fn parse_header(value: Option<&str>) -> Option<Vec<String>>",
        "a.rs\timpl Thing\t\tpub fn decode_into(&self, out: &mut Vec<u8>)",
        "a.rs\timpl<'a> ThingReader<'a>\t\tpub fn read_u8(&mut self) -> Result<u8>",
        "a.rs\t\t\timpl FromStr for Thing",
        "a.rs\t\t\timpl<'de> Deserialize<'de> for Thing",
        "a.rs\t\t\timpl TryFrom<&[u8]> for Thing",
        // a cursor taken by the name its own `impl` writes
        "a.rs\timpl<'a> Reader<'a>\t\tpub fn from_cursor(r: &mut Self) -> Result<Self>",
        "a.rs\timpl WireReader<'_>\t\tpub fn from_frame(r: &mut Self) -> Result<Self>",
        // no doors: a writer, a hash, a getter, a constructor from typed values
        "a.rs\timpl Thing\t\tpub fn to_binary(&self) -> Vec<u8>",
        "a.rs\t\t\tpub fn sha256(data: &[u8]) -> [u8; 32]",
        "a.rs\timpl Thing\t\tpub fn name(&self) -> &str",
        "a.rs\timpl Thing\t\tpub fn new(count: u32, strings: Vec<Strings>) -> Self",
        "a.rs\timpl Thing\t\tpub fn merged(other: &mut Self) -> Self",
        "a.rs\t\t\timpl Display for Thing",
    ]
    .join("\n");
    let (found, cursor_methods) = doors(&surface);
    let names: Vec<&str> = found.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "Thing::from_binary",
            "Thing::from_text",
            "SimplifiedThing::open",
            "Thing::from_owned",
            "parse_header",
            "Thing::decode_into",
            "impl FromStr for Thing",
            "impl<'de> Deserialize<'de> for Thing",
            "impl TryFrom<&[u8]> for Thing",
            "Reader::from_cursor",
            "WireReader::from_frame",
        ]
    );
    assert_eq!(cursor_methods, 1);
}

/// The class counts, pinned so that a row moved from one class to another is a change
/// of this line in the same diff: probed, tested, all value, prefix, not a reader.
#[test]
fn the_class_counts_are_pinned_843() {
    let mut counts = [0usize; 5];
    for (_, _, class) in ROWS.iter().chain(BY_NAME) {
        counts[match class {
            Probed => 0,
            Tested(..) => 1,
            AllValue(_) => 2,
            Prefix => 3,
            NotAReader(_) => 4,
        }] += 1;
    }
    assert_eq!(
        counts, CLASS_COUNTS,
        "probed, tested, all value, prefix, not a reader"
    );
    assert_eq!(counts[3], PREFIX_DOORS);
}

// all value 53 -> 55: the two hand-written `Deserialize` impls of
// `auth/transports/socketio/codec.rs` (`DispatchHead`, `Strict`) are each
// `AllValue(SERDE)`, framed by serde's reader as every other hand-written `Deserialize`.
// probed 83 -> 84: `SpendingTransactionRef::from_bytes`, the reader in place (#1851).
const CLASS_COUNTS: [usize; 5] = [84, 4, 55, 6, 24];

#[cfg(all(feature = "full", feature = "http"))]
#[path = "support/reader_door_probes_843.rs"]
mod probes;

/// Every row classed `Probed` has a probe, every probe a row, and each probe's door reads
/// the input this crate's writer made and refuses it with one more byte or character.
#[cfg(all(feature = "full", feature = "http"))]
#[test]
fn every_probed_door_reads_its_frame_and_refuses_one_more_byte_843() {
    let ran = probes::run();
    let mut refusals = Vec::new();
    let mut seen = BTreeSet::new();
    for (file, name, exact, longer) in &ran {
        assert!(
            seen.insert((*file, *name)),
            "two probes for `{file}` `{name}`"
        );
        let class = ROWS
            .iter()
            .chain(BY_NAME)
            .find(|(f, n, _)| f == file && n == name)
            .map(|r| r.2);
        if class != Some(Probed) {
            refusals.push(format!(
                "a probe for `{file}` `{name}`, whose row is {class:?}"
            ));
        }
        if !exact {
            refusals.push(format!(
                "`{file}` `{name}` refused the input this crate's writer made"
            ));
        }
        if *longer {
            refusals.push(format!(
                "`{file}` `{name}` read an input with one more byte or character after its frame"
            ));
        }
    }
    for (file, name, class) in ROWS.iter().chain(BY_NAME) {
        if *class == Probed && !seen.contains(&(*file, *name)) {
            refusals.push(format!(
                "`{file}` `{name}` is classed `Probed` and has no probe"
            ));
        }
    }
    assert!(
        refusals.is_empty(),
        "{} refusals:\n{}",
        refusals.len(),
        refusals.join("\n")
    );
}

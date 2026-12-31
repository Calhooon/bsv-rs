//! One reader and one writer for each wire format (#1331).
//!
//! Each format of `FORMATS` (the transaction, the Extended Format, the BEEF, the merkle
//! path, the script and the certificate) has one canonical reader and one canonical
//! writer, each a function of `src/` named by its file, its type and its name. Every
//! convenience door of the format reads through the one reader and writes through the one
//! writer: its body calls another function of the chain, and the chain ends at the
//! canonical function.
//!
//! The doors are found by signature in `docs/public-surface.txt`, as
//! `tests/arch_reader_doors_framing_843.rs` finds its doors, among the functions of an
//! `impl` of a format's own types (`OWNERS`) and the free functions that return a parsed
//! frame of their own type (`FREE_RETURNS`):
//!
//! - a reader: a function with no receiver named `from_*`, `parse_*`, `read_*` or
//!   `decode*` that takes `&[u8]`, `&str`, `Vec<u8>`, `String` or a `&mut Reader`, or a
//!   method named `parse_*`, `read_*` or `decode*`;
//! - a writer: a method named `to_*` that returns `Vec<u8>` or `String` (in or out of a
//!   `Result`), or a method named `to_*` or `write_*` that takes a `&mut Writer`;
//! - a free function (no `impl` container) that returns a type of `FREE_RETURNS`
//!   (`sighash::parse_transaction` into `RawTransaction`): a reader named by the function
//!   alone.
//!
//! Each door found is a line of `DOORS` with its format and its class, or the test fails
//! naming the door; a line whose door is gone fails too. The classes:
//!
//! - `reads` and `writes`: the door reaches the format's canonical reader or writer
//!   through `CALLS`;
//! - `part:<name>`: the door reaches the named function, which the canonical writer
//!   reaches in turn (a BEEF entry's writer, which the BEEF writer calls for each entry);
//! - `doubled:<reason>`: a second reader or writer of the format, stated with its reason;
//!   this test lists it and changes nothing;
//! - `other:<reason>`: the signature matched and the door reads or writes no binary frame
//!   of the format (an ASM text, a JSON form, a log line).
//!
//! `CALLS` is the chain, one edge a line (`from -> to | call`): a function, the function
//! its body calls, and the call as written. Each edge is read from the source: the function's body (its `impl`
//! block found by the type's name, `cfg(test)` items left out, comments and literals
//! opaque) holds the call's tokens, or the test fails naming the edge. An edge no door's
//! chain walks fails too, so the table dies with its lines.
//!
//! What this does not see, stated: a reader or writer of a format under the name of a type
//! that is not in `OWNERS`, or a free function that returns no type of `FREE_RETURNS`, is
//! not found here; a door classed `doubled` or `other` passes on its row's reason, which is
//! the word of whoever wrote the row and a line of the diff for a reviewer; an edge is a
//! call written in the body, so a body that calls the next function and also reads part of
//! the frame itself passes; a trait implementation (`FromStr`, `Deserialize`) is read by
//! the framing test, not here.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)] // Source reads are test assertions.

mod arch_support;

use std::collections::{BTreeMap, BTreeSet};

const SURFACE: &str = "docs/public-surface.txt";

/// The types whose doors are a format's doors.
const OWNERS: &[&str] = &[
    "Transaction",
    "SpendingTransaction",
    "SpendingTransactionRef",
    "Beef",
    "BeefTx",
    "MerklePath",
    "Script",
    "LockingScript",
    "UnlockingScript",
    "Certificate",
    "MasterCertificate",
    "VerifiableCertificate",
];

/// The parsed-frame types whose free functions (no `impl` container) are a format's readers:
/// a function returning one reads the frame into that type and is a door named by itself.
const FREE_RETURNS: &[&str] = &["RawTransaction"];

/// A format, its canonical reader and its canonical writer, each `file#Type::name` under
/// `src/` (`file#name` for a free function).
struct Format {
    name: &'static str,
    reader: &'static str,
    writer: &'static str,
}

const FORMATS: &[Format] = &[
    Format {
        name: "transaction",
        reader: "transaction/transaction/reader.rs#Transaction::read_one",
        writer: "transaction/transaction/fields.rs#Transaction::build_serialized_bytes",
    },
    Format {
        name: "extended-format",
        reader: "transaction/transaction/ef_reader.rs#Transaction::read_ef",
        writer: "transaction/transaction/writer.rs#Transaction::to_ef",
    },
    Format {
        name: "beef",
        reader: "transaction/beef/collect.rs#Beef::collect",
        writer: "transaction/beef_writable.rs#Beef::write_entries",
    },
    Format {
        name: "merkle-path",
        reader: "transaction/beef/in_memory.rs#MerklePath::read_bump",
        writer: "transaction/merkle_path.rs#MerklePath::write_unchecked",
    },
    Format {
        name: "script",
        reader: "script/script_cache.rs#Cache::from_bytes",
        writer: "script/script_bytes.rs#serialize_chunks",
    },
    Format {
        name: "certificate",
        reader: "auth/certificates/certificate_binary.rs#read_unsigned",
        writer: "auth/certificates/certificate.rs#Certificate::unsigned_prefix",
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// Reaches the format's canonical reader.
    Reads,
    /// Reaches the format's canonical writer.
    Writes,
    /// Reaches the named function, which the canonical writer reaches.
    WritesPart(&'static str),
    /// A second reader or writer of the format, with its reason.
    Doubled(&'static str),
    /// Reads or writes no binary frame of the format.
    OtherForm(&'static str),
}
use Class::{Doubled, OtherForm, Reads, Writes, WritesPart};

const ASM: &str = "the ASM text: chunks by their names, not the binary frame";
const JSON: &str = "the transaction's JSON form, its fields as members; a `hex` member read \
     through `from_hex`, the rest built from the fields";
const SCRIPT_OFFSETS: &str = "reads the frame for each script's offset and length and builds \
     no transaction, as the reference's `parseScriptOffsets` does; its own walk of the frame";
const SIGHASH_PARSE: &str = "the sighash module's own walk of the frame into `RawTransaction`, \
     its fields as bytes and no `Transaction`: `primitives` stands below `transaction` in the \
     module order and cannot call its reader";
const IN_PLACE: &str = "reads the frame for where each field lies in the caller's bytes and \
     builds no `Transaction`, which would copy every script; held to \
     `SpendingTransaction::from_bytes` over every truncation and single-byte change of a set of \
     transactions by `tests/spending_transaction_ref_1851.rs`";
const ENTRY_READER: &str = "reads one entry of the frame itself (the format byte, the BUMP \
     index, the transaction through `Transaction::from_reader`); no BEEF reader calls it since \
     the whole reader became the stream's collect mode";
const RAW_SCAN: &str = "judges the bytes as exactly one transaction by the raw-entry scan \
     (`beef_raw_frame::one_transaction`, the reference's `scanRawTransaction`) and holds them \
     unparsed";
const LOG: &str = "a log text of the BUMPs and entries, no frame";
const ENTRY_WRITER: &str = "transaction/beef_tx_writer.rs#BeefTx::write_unchecked";

/// Every door found by signature, one a line: its format, its file under `src/`, its type
/// and name, and its class (`reads`, `writes`, or a word that names a constant above).
const DOORS: &str = "
transaction      transaction/transaction/reader.rs     Transaction::from_binary                       reads
transaction      transaction/transaction/reader.rs     Transaction::from_hex                          reads
transaction      transaction/transaction/reader.rs     Transaction::from_reader                       reads
transaction      transaction/beef/parse_budget.rs      Transaction::from_binary_with_parse_budget     reads
transaction      transaction/spending.rs               SpendingTransaction::from_bytes                reads
transaction      transaction/judge.rs                  SpendingTransaction::from_plain_or_extended    reads
transaction      transaction/spending_ref.rs           SpendingTransactionRef::from_bytes             doubled:IN_PLACE
transaction      transaction/transaction/reader.rs     Transaction::parse_script_offsets              doubled:SCRIPT_OFFSETS
transaction      primitives/bsv/sighash.rs             parse_transaction                              doubled:SIGHASH_PARSE
transaction      transaction/transaction/writer.rs     Transaction::to_binary                         writes
transaction      transaction/transaction/writer.rs     Transaction::to_hex                            writes
transaction      transaction/tx_json.rs                Transaction::from_json                         other:JSON
transaction      transaction/tx_json.rs                Transaction::to_json                           other:JSON
transaction      transaction/tx_json.rs                Transaction::to_json_pretty                    other:JSON
extended-format  transaction/transaction/reader.rs     Transaction::from_ef                           reads
extended-format  transaction/transaction/reader.rs     Transaction::from_hex_ef                       reads
extended-format  transaction/transaction/writer.rs     Transaction::to_ef                             writes
extended-format  transaction/transaction/writer.rs     Transaction::to_hex_ef                         writes
beef             transaction/beef/inherent.rs          Beef::from_binary                              reads
beef             transaction/beef/inherent.rs          Beef::from_hex                                 reads
beef             transaction/beef/inherent.rs          Beef::from_reader                              reads
beef             transaction/beef/parse_budget.rs      Beef::from_binary_with_parse_budget            reads
beef             transaction/transaction/beef_doors.rs Transaction::from_beef                         reads
beef             transaction/transaction/beef_doors.rs Transaction::from_beef_with_limits             reads
beef             transaction/transaction/beef_doors.rs Transaction::from_atomic_beef                  reads
beef             transaction/transaction/beef_doors.rs Transaction::from_atomic_beef_with_limits      reads
beef             transaction/transaction/beef_doors.rs Transaction::from_beef_subject                 reads
beef             transaction/beef/link.rs              Transaction::from_beef_with_budget             reads
beef             transaction/beef/parse_budget.rs      Transaction::from_beef_with_parse_budget       reads
beef             transaction/beef/parse_budget.rs      Transaction::from_beef_with_limits_and_parse_budget reads
beef             transaction/beef/parse_budget.rs      Transaction::from_atomic_beef_with_parse_budget reads
beef             transaction/beef/parse_budget.rs      Transaction::from_beef_subject_with_budget     reads
beef             transaction/beef_tx.rs                BeefTx::from_reader                            doubled:ENTRY_READER
beef             transaction/beef_tx.rs                BeefTx::from_raw_tx                            doubled:RAW_SCAN
beef             transaction/beef_writable.rs          Beef::to_binary                                writes
beef             transaction/beef_writable.rs          Beef::to_hex                                   writes
beef             transaction/beef_writable.rs          Beef::to_writer                                writes
beef             transaction/beef_atomic.rs            Beef::to_binary_atomic                         writes
beef             transaction/transaction/beef_doors.rs Transaction::to_beef                           writes
beef             transaction/transaction/beef_doors.rs Transaction::to_beef_v1                        writes
beef             transaction/transaction/beef_doors.rs Transaction::to_atomic_beef                    writes
beef             transaction/beef_tx_writer.rs         BeefTx::to_writer                              part:ENTRY_WRITER
beef             transaction/beef/inherent.rs          Beef::to_log_string                            other:LOG
merkle-path      transaction/merkle_path.rs            MerklePath::from_binary                        reads
merkle-path      transaction/merkle_path.rs            MerklePath::from_hex                           reads
merkle-path      transaction/merkle_path.rs            MerklePath::from_reader                        reads
merkle-path      transaction/beef/parse_budget.rs      MerklePath::from_binary_with_parse_budget      reads
merkle-path      transaction/merkle_path.rs            MerklePath::to_binary                          writes
merkle-path      transaction/merkle_path.rs            MerklePath::to_hex                             writes
merkle-path      transaction/merkle_path.rs            MerklePath::to_writer                          writes
script           script/script.rs                      Script::from_binary                            reads
script           script/script.rs                      Script::from_hex                               reads
script           script/script.rs                      Script::to_binary                              writes
script           script/script.rs                      Script::to_hex                                 writes
script           script/script_asm.rs                  Script::from_asm                               other:ASM
script           script/script_asm.rs                  Script::to_asm                                 other:ASM
script           script/locking_script.rs              LockingScript::from_binary                     reads
script           script/locking_script.rs              LockingScript::from_hex                        reads
script           script/locking_script.rs              LockingScript::to_binary                       writes
script           script/locking_script.rs              LockingScript::to_hex                          writes
script           script/locking_script.rs              LockingScript::from_asm                        other:ASM
script           script/locking_script.rs              LockingScript::to_asm                          other:ASM
script           script/unlocking_script.rs            UnlockingScript::from_binary                   reads
script           script/unlocking_script.rs            UnlockingScript::from_hex                      reads
script           script/unlocking_script.rs            UnlockingScript::to_binary                     writes
script           script/unlocking_script.rs            UnlockingScript::to_hex                        writes
script           script/unlocking_script.rs            UnlockingScript::from_asm                      other:ASM
script           script/unlocking_script.rs            UnlockingScript::to_asm                        other:ASM
certificate      auth/certificates/certificate.rs      Certificate::from_binary                       reads
certificate      auth/certificates/certificate.rs      Certificate::to_binary                         writes
";

/// The chain, one edge a line: a function (`file#Type::name` under `src/`), the function
/// its body calls, and the call as written, after ` | `.
const CALLS: &str = "
transaction/transaction/reader.rs#Transaction::from_binary -> transaction/transaction/fields.rs#Transaction::read_exact | Self::read_exact(
transaction/transaction/reader.rs#Transaction::from_hex -> transaction/transaction/fields.rs#Transaction::read_exact | Self::read_exact(
transaction/transaction/fields.rs#Transaction::read_exact -> transaction/transaction/reader.rs#Transaction::from_whole | Self::from_whole(
transaction/transaction/reader.rs#Transaction::from_whole -> transaction/transaction/reader.rs#Transaction::from_reader | Self::from_reader(
transaction/transaction/reader.rs#Transaction::from_reader -> transaction/transaction/reader.rs#Transaction::read_one | Self::read_one(
transaction/beef/parse_budget.rs#Transaction::from_binary_with_parse_budget -> transaction/transaction/reader.rs#Transaction::from_binary | Self::from_binary(
transaction/spending.rs#SpendingTransaction::from_bytes -> transaction/transaction/reader.rs#Transaction::from_binary_as_node | Transaction::from_binary_as_node(
transaction/judge.rs#SpendingTransaction::from_plain_or_extended -> transaction/transaction/ef_reader.rs#Transaction::from_plain_or_extended_as_node | Transaction::from_plain_or_extended_as_node(
transaction/transaction/ef_reader.rs#Transaction::from_plain_or_extended_as_node -> transaction/transaction/reader.rs#Transaction::from_binary_as_node | Self::from_binary_as_node(
transaction/transaction/reader.rs#Transaction::from_binary_as_node -> transaction/transaction/reader.rs#Transaction::read_one | Self::read_one(
transaction/transaction/writer.rs#Transaction::to_binary -> transaction/transaction/fields.rs#Transaction::serialized_bytes | self.serialized_bytes(
transaction/transaction/writer.rs#Transaction::to_hex -> transaction/transaction/fields.rs#Transaction::serialized_hex | self.serialized_hex(
transaction/transaction/fields.rs#Transaction::serialized_hex -> transaction/transaction/fields.rs#Transaction::serialized_bytes | self.serialized_bytes(
transaction/transaction/fields.rs#Transaction::serialized_bytes -> transaction/transaction/fields.rs#Transaction::build_serialized_bytes | self.build_serialized_bytes(
transaction/transaction/reader.rs#Transaction::from_ef -> transaction/transaction/ef_reader.rs#Transaction::read_ef | Self::read_ef(
transaction/transaction/reader.rs#Transaction::from_hex_ef -> transaction/transaction/reader.rs#Transaction::from_ef | Self::from_ef(
transaction/transaction/writer.rs#Transaction::to_hex_ef -> transaction/transaction/writer.rs#Transaction::to_ef | self.to_ef(
transaction/beef/inherent.rs#Beef::from_binary -> transaction/beef/collect.rs#Beef::collect | Self::collect(
transaction/beef/inherent.rs#Beef::from_hex -> transaction/beef/inherent.rs#Beef::from_binary | Self::from_binary(
transaction/beef/inherent.rs#Beef::from_reader -> transaction/beef/collect.rs#Beef::collect | Self::collect(
transaction/beef/parse_budget.rs#Beef::from_binary_with_parse_budget -> transaction/beef/inherent.rs#Beef::from_binary | Self::from_binary(
transaction/transaction/beef_doors.rs#Transaction::from_beef -> transaction/transaction/beef_doors.rs#Transaction::from_beef_with_limits | Self::from_beef_with_limits(
transaction/transaction/beef_doors.rs#Transaction::from_beef_with_limits -> transaction/beef/inherent.rs#Beef::from_binary | Beef::from_binary(
transaction/transaction/beef_doors.rs#Transaction::from_atomic_beef -> transaction/transaction/beef_doors.rs#Transaction::from_atomic_beef_with_limits | Self::from_atomic_beef_with_limits(
transaction/transaction/beef_doors.rs#Transaction::from_atomic_beef_with_limits -> transaction/beef/inherent.rs#Beef::from_binary | Beef::from_binary(
transaction/transaction/beef_doors.rs#Transaction::from_beef_subject -> transaction/beef/inherent.rs#Beef::from_binary | Beef::from_binary(
transaction/beef/link.rs#Transaction::from_beef_with_budget -> transaction/beef/inherent.rs#Beef::from_binary | Beef::from_binary(
transaction/beef/parse_budget.rs#Transaction::from_beef_with_parse_budget -> transaction/transaction/beef_doors.rs#Transaction::from_beef | Self::from_beef(
transaction/beef/parse_budget.rs#Transaction::from_beef_with_limits_and_parse_budget -> transaction/transaction/beef_doors.rs#Transaction::from_beef_with_limits | Self::from_beef_with_limits(
transaction/beef/parse_budget.rs#Transaction::from_atomic_beef_with_parse_budget -> transaction/transaction/beef_doors.rs#Transaction::from_atomic_beef | Self::from_atomic_beef(
transaction/beef/parse_budget.rs#Transaction::from_beef_subject_with_budget -> transaction/transaction/beef_doors.rs#Transaction::from_beef_subject | Self::from_beef_subject(
transaction/beef_writable.rs#Beef::to_binary -> transaction/beef_writable.rs#Beef::to_writer | self.to_writer(
transaction/beef_writable.rs#Beef::to_hex -> transaction/beef_writable.rs#Beef::to_binary | self.to_binary(
transaction/beef_writable.rs#Beef::to_writer -> transaction/beef_writable.rs#Beef::write_checked | self.write_checked(
transaction/beef_writable.rs#Beef::write_checked -> transaction/beef_writable.rs#Beef::write_entries | self.write_entries(
transaction/beef_writable.rs#Beef::write_entries -> transaction/beef_tx_writer.rs#BeefTx::write_unchecked | .write_unchecked(writer, self.version)
transaction/beef_tx_writer.rs#BeefTx::to_writer -> transaction/beef_tx_writer.rs#BeefTx::write_unchecked | self.write_unchecked(
transaction/beef_atomic.rs#Beef::to_binary_atomic -> transaction/beef_atomic.rs#Beef::atomic_bytes | self.atomic_bytes(
transaction/beef_atomic.rs#Beef::to_binary_atomic_subject_last -> transaction/beef_atomic.rs#Beef::atomic_bytes | self.atomic_bytes(
transaction/beef_atomic.rs#Beef::atomic_bytes -> transaction/beef_atomic.rs#AtomicBatch::bytes | .bytes(txid, subject_last)
transaction/beef_atomic.rs#AtomicBatch::bytes -> transaction/beef_writable.rs#Beef::write_checked | closure.write_checked(
transaction/transaction/beef_doors.rs#Transaction::to_beef -> transaction/beef_writable.rs#Beef::to_binary | beef.to_binary(
transaction/transaction/beef_doors.rs#Transaction::to_beef_v1 -> transaction/beef_writable.rs#Beef::to_binary | beef.to_binary(
transaction/transaction/beef_doors.rs#Transaction::to_atomic_beef -> transaction/beef_atomic.rs#Beef::to_binary_atomic_subject_last | beef.to_binary_atomic_subject_last(
transaction/merkle_path.rs#MerklePath::from_binary -> transaction/beef/in_memory.rs#MerklePath::read_bump | Self::read_bump(
transaction/merkle_path.rs#MerklePath::from_hex -> transaction/merkle_path.rs#MerklePath::from_binary | Self::from_binary(
transaction/merkle_path.rs#MerklePath::from_reader -> transaction/beef/in_memory.rs#MerklePath::read_bump | Self::read_bump(
transaction/beef/parse_budget.rs#MerklePath::from_binary_with_parse_budget -> transaction/merkle_path.rs#MerklePath::from_binary | Self::from_binary(
transaction/merkle_path.rs#MerklePath::to_binary -> transaction/merkle_path.rs#MerklePath::to_writer | self.to_writer(
transaction/merkle_path.rs#MerklePath::to_hex -> transaction/merkle_path.rs#MerklePath::to_binary | self.to_binary(
transaction/merkle_path.rs#MerklePath::to_writer -> transaction/merkle_path.rs#MerklePath::write_unchecked | self.write_unchecked(
script/script.rs#Script::from_binary -> script/script_cache.rs#Cache::from_bytes | cache::Cache::from_bytes(
script/script.rs#Script::from_hex -> script/script_cache.rs#Cache::from_bytes | cache::Cache::from_bytes(
script/script.rs#Script::to_binary -> script/script_cache.rs#Cache::bytes | self.cache.bytes(
script/script.rs#Script::to_hex -> script/script_cache.rs#Cache::hex | self.cache.hex(
script/script_cache.rs#Cache::hex -> script/script_cache.rs#Cache::bytes | self.bytes(
script/script_cache.rs#Cache::bytes -> script/script_bytes.rs#serialize_chunks | serialize_chunks(
script/locking_script.rs#LockingScript::from_binary -> script/script.rs#Script::from_binary | Script::from_binary(
script/locking_script.rs#LockingScript::from_hex -> script/script.rs#Script::from_hex | Script::from_hex(
script/locking_script.rs#LockingScript::to_binary -> script/script.rs#Script::to_binary | self.0.to_binary(
script/locking_script.rs#LockingScript::to_hex -> script/script.rs#Script::to_hex | self.0.to_hex(
script/unlocking_script.rs#UnlockingScript::from_binary -> script/script.rs#Script::from_binary | Script::from_binary(
script/unlocking_script.rs#UnlockingScript::from_hex -> script/script.rs#Script::from_hex | Script::from_hex(
script/unlocking_script.rs#UnlockingScript::to_binary -> script/script.rs#Script::to_binary | self.0.to_binary(
script/unlocking_script.rs#UnlockingScript::to_hex -> script/script.rs#Script::to_hex | self.0.to_hex(
auth/certificates/certificate.rs#Certificate::from_binary -> auth/certificates/certificate_binary.rs#read_unsigned | read_unsigned(
auth/certificates/certificate.rs#Certificate::to_binary -> auth/certificates/certificate.rs#Certificate::unsigned_prefix | self.unsigned_prefix(
";

/// A reason's constant by its word in `DOORS`.
fn reason(word: &str) -> &'static str {
    match word {
        "ASM" => ASM,
        "JSON" => JSON,
        "SCRIPT_OFFSETS" => SCRIPT_OFFSETS,
        "SIGHASH_PARSE" => SIGHASH_PARSE,
        "IN_PLACE" => IN_PLACE,
        "ENTRY_READER" => ENTRY_READER,
        "RAW_SCAN" => RAW_SCAN,
        "LOG" => LOG,
        "ENTRY_WRITER" => ENTRY_WRITER,
        _ => panic!("DOORS names no reason `{word}`"),
    }
}

/// `DOORS` read: `(file, Type::name, format, class)` a row.
fn rows(text: &'static str) -> Vec<(&'static str, &'static str, &'static str, Class)> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let cells: Vec<&'static str> = line.split_whitespace().collect();
            let [format, file, name, class] = cells[..] else {
                panic!("a DOORS line of other than four cells: {line}");
            };
            let class = match class.split_once(':') {
                None if class == "reads" => Reads,
                None if class == "writes" => Writes,
                Some(("part", word)) => WritesPart(reason(word)),
                Some(("doubled", word)) => Doubled(reason(word)),
                Some(("other", word)) => OtherForm(reason(word)),
                _ => panic!("a DOORS line of no class: {line}"),
            };
            (file, name, format, class)
        })
        .collect()
}

/// `CALLS` read: `(from, call, to)` an edge.
fn edges(text: &'static str) -> Vec<(&'static str, &'static str, &'static str)> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let (nodes, call) = line
                .split_once(" | ")
                .unwrap_or_else(|| panic!("a CALLS line with no call: {line}"));
            let (from, to) = nodes
                .split_once(" -> ")
                .unwrap_or_else(|| panic!("a CALLS line with no `->`: {line}"));
            (from, call, to)
        })
        .collect()
}

/// One door of the surface: its file, `Type::name`, and whether it reads or writes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Door {
    file: String,
    name: String,
    reader: bool,
}

/// The type an `impl` container names (`impl<'a> Reader<'a>` is `Reader`; a trait
/// implementation is no container of a door here).
fn owner_of(container: &str) -> Option<String> {
    let rest = container.strip_prefix("impl")?;
    if container.contains(" for ") {
        return None;
    }
    let mut rest = rest;
    if rest.starts_with('<') {
        let mut depth = 0usize;
        for (i, c) in rest.char_indices() {
            match c {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        rest = &rest[i + 1..];
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    let name: String = rest
        .trim_start()
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

/// A function line's name, parameters and return type, or `None`.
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
    let open = rest.find('(')?;
    let mut depth = 0usize;
    let mut close = None;
    for (i, c) in rest[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close?;
    let params = rest[open + 1..close].to_string();
    let returns = rest[close + 1..]
        .trim_start()
        .strip_prefix("-> ")
        .map(|r| r.split(" where ").next().unwrap_or(r).trim().to_string())
        .unwrap_or_default();
    Some((name, params, returns))
}

fn has_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
            && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
    })
}

/// The doors of a surface text, by the header's signature rule.
fn doors(surface: &str) -> Vec<Door> {
    let mut found = Vec::new();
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
        let owner = owner_of(container);
        if owner.as_deref().is_some_and(|o| !OWNERS.contains(&o)) {
            continue;
        }
        let Some((name, params, returns)) = function_parts(item) else {
            continue;
        };
        let Some(owner) = owner else {
            // A free function (an empty container) reads the frame into a parsed type of
            // its own (`FREE_RETURNS`): a reader door named by the function alone. A trait
            // implementation (a container `owner_of` does not name) is the framing test's.
            if container.trim().is_empty() && FREE_RETURNS.iter().any(|&t| has_word(&returns, t)) {
                found.push(Door {
                    file: file.to_string(),
                    name,
                    reader: true,
                });
            }
            continue;
        };
        let first = params.split(',').next().unwrap_or("").trim();
        let method = matches!(first, "self" | "&self" | "&mut self" | "mut self");
        let input = params.contains("&[u8]")
            || (params.contains("&'") && params.contains(" [u8]"))
            || params.contains("&str")
            || params.contains("&mut Reader")
            || params.contains("Vec<u8>")
            || has_word(&params, "String");
        let reader_stem = ["parse_", "read_", "decode"]
            .iter()
            .any(|s| name.starts_with(s));
        let reader = if method {
            reader_stem
        } else {
            input && (reader_stem || name.starts_with("from_"))
        };
        let frame = matches!(
            returns.as_str(),
            "Vec<u8>" | "String" | "Result<Vec<u8>>" | "Result<String>"
        );
        let writer = method
            && ((name.starts_with("to_") && frame)
                || ((name.starts_with("to_") || name.starts_with("write_"))
                    && params.contains("&mut Writer")));
        if reader || writer {
            found.push(Door {
                file: file.to_string(),
                name: format!("{owner}::{name}"),
                reader,
            });
        }
    }
    found.sort();
    found
}

/// The tokens of a text joined by one space (`Self::read_one(` reads `Self : : read_one (`
/// or as the scanner splits it): the form a call and a body are compared in.
fn spaced(text: &str) -> String {
    arch_support::joined(&arch_support::code_tokens(text, false))
}

/// The body of `Type::name` (or the free function `name`) in a file's text, its tokens
/// joined, `cfg(test)` items left out; `Err` when there is none or more than one.
fn body_of(text: &str, function: &str) -> Result<String, String> {
    let tokens = arch_support::code_tokens(text, false);
    let (owner, name) = match function.rsplit_once("::") {
        Some((owner, name)) => (Some(owner), name),
        None => (None, function),
    };
    // The `impl` blocks: their range and the type each names.
    let mut blocks: Vec<(usize, usize, Option<String>)> = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i].text == "impl" {
            let mut j = i + 1;
            while j < tokens.len() && tokens[j].text != "{" && tokens[j].text != ";" {
                j += 1;
            }
            if j < tokens.len() && tokens[j].text == "{" {
                let header: Vec<&str> = tokens[i + 1..j].iter().map(|t| t.text).collect();
                let named = if header.contains(&"for") {
                    None
                } else {
                    let mut depth = 0i32;
                    header
                        .iter()
                        .find(|t| {
                            match **t {
                                "<" => depth += 1,
                                ">" => depth -= 1,
                                _ => {
                                    return depth == 0
                                        && t.chars().all(|c| c.is_alphanumeric() || c == '_')
                                }
                            }
                            false
                        })
                        .map(ToString::to_string)
                };
                let end = arch_support::group_end(&tokens, j);
                blocks.push((j, end, named));
                i = end;
                continue;
            }
        }
        i += 1;
    }
    let mut bodies = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        if token.text != "fn"
            || tokens.get(at + 1).map(|t| t.text) != Some(name)
            || !tokens
                .get(at + 2)
                .is_some_and(|t| matches!(t.text, "(" | "<"))
        {
            continue;
        }
        let block = blocks
            .iter()
            .find(|(start, end, _)| *start < at && at < *end);
        let inside = match (owner, block) {
            (Some(owner), Some((_, _, Some(named)))) => named == owner,
            (None, None) => true,
            _ => false,
        };
        if !inside {
            continue;
        }
        let open = (at..tokens.len())
            .find(|k| tokens[*k].text == "{" && !tokens[*k].literal)
            .ok_or_else(|| format!("`{function}` has no body"))?;
        let end = arch_support::group_end(&tokens, open);
        bodies.push(arch_support::joined(&tokens[open..end]));
    }
    match bodies.len() {
        1 => Ok(bodies.remove(0)),
        0 => Err(format!("no `fn {function}` found")),
        n => Err(format!("`fn {function}` found {n} times")),
    }
}

/// `file#function` split, the file under `src/`.
fn split(node: &str) -> (&str, &str) {
    node.split_once('#')
        .unwrap_or_else(|| panic!("a node is `file#function`: {node}"))
}

/// The nodes `start` reaches through `calls`, itself included.
fn reach(start: &str, calls: &[(&str, &str, &str)]) -> BTreeSet<String> {
    let mut seen = BTreeSet::from([start.to_string()]);
    let mut stack = vec![start.to_string()];
    while let Some(node) = stack.pop() {
        for (from, _, to) in calls {
            if *from == node && seen.insert(to.to_string()) {
                stack.push(to.to_string());
            }
        }
    }
    seen
}

/// Every refusal of the rule over a surface, a source reader, the doors' rows and the
/// chain, one a line naming its door, edge or row.
fn errors(
    surface: &str,
    source: &dyn Fn(&str) -> Option<String>,
    rows: &[(&str, &str, &str, Class)],
    calls: &[(&str, &str, &str)],
) -> Vec<String> {
    let mut errors = Vec::new();
    let found = doors(surface);
    let mut used_rows = BTreeSet::new();
    for door in &found {
        match rows
            .iter()
            .position(|(file, name, _, _)| *file == door.file && *name == door.name)
        {
            Some(at) => {
                used_rows.insert(at);
            }
            None => errors.push(format!(
                "src/{}: `{}` {} a format by its signature and has no row; add (\"{}\", \"{}\", <format>, <class>) to DOORS",
                door.file,
                door.name,
                if door.reader { "reads" } else { "writes" },
                door.file,
                door.name
            )),
        }
    }
    let mut walked: BTreeSet<String> = BTreeSet::new();
    for (at, (file, name, format, class)) in rows.iter().enumerate() {
        if !used_rows.contains(&at) {
            errors.push(format!(
                "src/{file}: the row of `{name}` names no door of {SURFACE}; delete it"
            ));
            continue;
        }
        let Some(spec) = FORMATS.iter().find(|f| f.name == *format) else {
            errors.push(format!("src/{file}: `{name}` names no format `{format}`"));
            continue;
        };
        let node = format!("{file}#{name}");
        let reached = reach(&node, calls);
        let (target, through): (String, Option<BTreeSet<String>>) = match class {
            Reads => (spec.reader.to_string(), None),
            Writes => (spec.writer.to_string(), None),
            WritesPart(part) => (part.to_string(), Some(reach(spec.writer, calls))),
            Doubled(_) | OtherForm(_) => continue,
        };
        walked.extend(reached.iter().cloned());
        if !reached.contains(&target) {
            errors.push(format!(
                "src/{file}: `{name}` does not reach `{target}` through CALLS: a {format} door holds no reader or writer of its own"
            ));
        }
        if let Some(canonical) = through {
            walked.extend(canonical.iter().cloned());
            if !canonical.contains(&target) {
                errors.push(format!(
                    "src/{file}: `{target}` is no part the {format} format's canonical function reaches"
                ));
            }
        }
    }
    for (from, call, to) in calls {
        if !walked.contains(*from) {
            errors.push(format!(
                "the edge `{from}` -> `{to}` is walked by no door's chain; delete it"
            ));
            continue;
        }
        let (file, function) = split(from);
        let Some(text) = source(file) else {
            errors.push(format!(
                "src/{file}: no such file, named by the edge `{from}`"
            ));
            continue;
        };
        match body_of(&text, function) {
            Ok(body) => {
                // A leading token boundary: ` read_unsigned (` must not match
                // ` try_read_unsigned (`, nor ` Self :: read_one (` match ` MySelf :: …`.
                if !format!(" {body}").contains(&format!(" {}", spaced(call))) {
                    errors.push(format!(
                        "src/{file}: `{function}` does not call `{call}`, the edge to `{to}`"
                    ));
                }
            }
            Err(e) => errors.push(format!("src/{file}: {e}")),
        }
        let (to_file, to_function) = split(to);
        match source(to_file) {
            None => errors.push(format!("src/{to_file}: no such file, named by `{to}`")),
            Some(text) => {
                if let Err(e) = body_of(&text, to_function) {
                    errors.push(format!("src/{to_file}: {e}"));
                }
            }
        }
    }
    errors
}

fn tree_source(file: &str) -> Option<String> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join(file);
    std::fs::read_to_string(path)
        .ok()
        .map(|t| arch_support::normalize(&t))
}

#[test]
fn every_wire_format_door_reads_and_writes_through_the_one_reader_and_writer_1331() {
    let surface = arch_support::read(SURFACE);
    let errors = errors(&surface, &tree_source, &rows(DOORS), &edges(CALLS));
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn each_format_names_one_reader_and_one_writer_that_exist_1331() {
    let mut names = BTreeSet::new();
    for format in FORMATS {
        assert!(
            names.insert(format.name),
            "the format `{}` is named twice",
            format.name
        );
        for node in [format.reader, format.writer] {
            let (file, function) = split(node);
            let text = tree_source(file).unwrap_or_else(|| panic!("src/{file}: no such file"));
            body_of(&text, function).unwrap_or_else(|e| panic!("src/{file}: {e}"));
        }
    }
    for wanted in [
        "transaction",
        "beef",
        "merkle-path",
        "script",
        "certificate",
    ] {
        assert!(
            names.contains(wanted),
            "the format `{wanted}` has no canonical pair"
        );
    }
    let mut seen = BTreeMap::new();
    for (file, name, format, class) in rows(DOORS) {
        assert!(
            seen.insert((file, name), (format, class)).is_none(),
            "the row `{file}` `{name}` is written twice"
        );
    }
}

// The planted faults: a small surface and sources the rule reads as it reads the tree's.

const PLANTED_SURFACE: &str = "\
# planted\n\
transaction/transaction/reader.rs\timpl Transaction\t\tpub fn from_binary(bin: &[u8]) -> Result<Self>\n\
transaction/transaction/reader.rs\timpl Transaction\t\tpub fn from_hex(hex: &str) -> Result<Self>\n\
transaction/transaction/writer.rs\timpl Transaction\t\tpub fn to_hex(&self) -> String\n\
transaction/transaction/writer.rs\timpl Transaction\t\tpub fn hash(&self) -> [u8; 32]\n\
script/script.rs\timpl Script\t\tpub fn write_bin(&mut self, bin: &[u8]) -> &mut Self\n\
script/script.rs\timpl Default for Script\t\tpub fn default() -> Self\n\
";

const PLANTED_READER: &str = "
impl Transaction {
    pub fn from_binary(bin: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bin);
        Self::read_one(&mut reader)
    }
    pub fn from_hex(hex: &str) -> Result<Self> {
        Self::from_binary(&from_hex(hex)?)
    }
    fn read_one(reader: &mut Reader) -> Result<Self> { todo() }
}
";

const PLANTED_WRITER: &str = "
impl Transaction {
    pub fn to_hex(&self) -> String { to_hex(&self.build_serialized_bytes()) }
}
";

const PLANTED_FIELDS: &str = "
impl Transaction {
    fn build_serialized_bytes(&self) -> Vec<u8> { Vec::new() }
}
";

const PLANTED_ROWS: &[(&str, &str, &str, Class)] = &[
    (
        "transaction/transaction/reader.rs",
        "Transaction::from_binary",
        "transaction",
        Reads,
    ),
    (
        "transaction/transaction/reader.rs",
        "Transaction::from_hex",
        "transaction",
        Reads,
    ),
    (
        "transaction/transaction/writer.rs",
        "Transaction::to_hex",
        "transaction",
        Writes,
    ),
];

const PLANTED_CALLS: &[(&str, &str, &str)] = &[
    (
        "transaction/transaction/reader.rs#Transaction::from_binary",
        "Self::read_one(",
        "transaction/transaction/reader.rs#Transaction::read_one",
    ),
    (
        "transaction/transaction/reader.rs#Transaction::from_hex",
        "Self::from_binary(",
        "transaction/transaction/reader.rs#Transaction::from_binary",
    ),
    (
        "transaction/transaction/writer.rs#Transaction::to_hex",
        "self.build_serialized_bytes(",
        "transaction/transaction/fields.rs#Transaction::build_serialized_bytes",
    ),
];

fn planted<'a>(reader: &'a str, writer: &'a str) -> impl Fn(&str) -> Option<String> + 'a {
    move |file: &str| match file {
        "transaction/transaction/reader.rs" => Some(reader.to_string()),
        "transaction/transaction/writer.rs" => Some(writer.to_string()),
        "transaction/transaction/fields.rs" => Some(PLANTED_FIELDS.to_string()),
        _ => None,
    }
}

#[test]
fn the_planted_formats_doors_pass_when_each_reaches_its_canonical_function_1331() {
    let source = planted(PLANTED_READER, PLANTED_WRITER);
    let errors = errors(PLANTED_SURFACE, &source, PLANTED_ROWS, PLANTED_CALLS);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let found = doors(PLANTED_SURFACE);
    assert_eq!(
        found.len(),
        3,
        "the hash, a builder and a trait's function are no doors: {found:?}"
    );
}

#[test]
fn a_second_reader_of_a_format_without_a_row_is_refused_1331() {
    let surface = format!(
        "{PLANTED_SURFACE}transaction/transaction/reader.rs\timpl Transaction\t\tpub fn from_bytes_again(bin: &[u8]) -> Result<Self>\n"
    );
    let source = planted(PLANTED_READER, PLANTED_WRITER);
    let errors = errors(&surface, &source, PLANTED_ROWS, PLANTED_CALLS);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("`Transaction::from_bytes_again` reads a format")),
        "{errors:?}"
    );
}

#[test]
fn a_second_writer_of_a_format_without_a_row_is_refused_1331() {
    let surface = format!(
        "{PLANTED_SURFACE}transaction/transaction/writer.rs\timpl Transaction\t\tpub fn to_bytes_again(&self) -> Result<Vec<u8>>\n"
    );
    let source = planted(PLANTED_READER, PLANTED_WRITER);
    let errors = errors(&surface, &source, PLANTED_ROWS, PLANTED_CALLS);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("`Transaction::to_bytes_again` writes a format")),
        "{errors:?}"
    );
}

#[test]
fn a_door_that_reads_the_frame_itself_is_refused_1331() {
    // `from_hex` reads the bytes with a reader of its own and calls nothing of the chain.
    let reader = PLANTED_READER.replace(
        "Self::from_binary(&from_hex(hex)?)",
        "let mut reader = Reader::new(&from_hex(hex)?); Ok(Transaction { version: reader.read_u32_le()? })",
    );
    let source = planted(&reader, PLANTED_WRITER);
    let errors = errors(PLANTED_SURFACE, &source, PLANTED_ROWS, PLANTED_CALLS);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("`Transaction::from_hex` does not call `Self::from_binary(`")),
        "{errors:?}"
    );
}

#[test]
fn a_door_whose_chain_ends_short_of_the_canonical_function_is_refused_1331() {
    // The row claims the door writes; its chain reaches no canonical writer.
    let calls: Vec<(&str, &str, &str)> = PLANTED_CALLS
        .iter()
        .filter(|(from, _, _)| !from.ends_with("to_hex"))
        .copied()
        .collect();
    let source = planted(PLANTED_READER, PLANTED_WRITER);
    let errors = errors(PLANTED_SURFACE, &source, PLANTED_ROWS, &calls);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("`Transaction::to_hex` does not reach")),
        "{errors:?}"
    );
}

#[test]
fn a_row_or_an_edge_that_matches_nothing_is_refused_1331() {
    let mut rows = PLANTED_ROWS.to_vec();
    rows.push((
        "transaction/transaction/reader.rs",
        "Transaction::from_gone",
        "transaction",
        Reads,
    ));
    let mut calls = PLANTED_CALLS.to_vec();
    calls.push((
        "transaction/transaction/reader.rs#Transaction::from_gone",
        "Self::read_one(",
        "transaction/transaction/reader.rs#Transaction::read_one",
    ));
    let source = planted(PLANTED_READER, PLANTED_WRITER);
    let errors = errors(PLANTED_SURFACE, &source, &rows, &calls);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("the row of `Transaction::from_gone` names no door")),
        "{errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("is walked by no door's chain")),
        "{errors:?}"
    );
}

#[test]
fn a_function_is_found_in_its_own_types_impl_and_not_in_a_test_module_1331() {
    let text = "
impl Other { fn read(&self) -> u8 { self.other() } }
impl<'a> Owner<'a> { fn read(&self) -> u8 { self.mine() } }
impl Trait for Owner<'_> { fn read(&self) -> u8 { self.trait_one() } }
fn read() -> u8 { free() }
#[cfg(test)]
mod tests { impl Owner<'_> { fn read(&self) -> u8 { self.test_one() } } }
";
    assert!(body_of(text, "Owner::read").unwrap().contains("mine"));
    assert!(body_of(text, "Other::read").unwrap().contains("other"));
    assert!(body_of(text, "read").unwrap().contains("free"));
    assert!(body_of(text, "Owner::gone").is_err());
}

#[test]
fn a_free_function_that_returns_a_parsed_frame_is_found_as_a_reader_1331() {
    // A free function (an empty container) that returns a type of `FREE_RETURNS` is a
    // reader door named by the function alone, where a container `owner_of` cannot name was
    // skipped before: so a second reader of a frame added under no `OWNERS` type, as
    // `sighash::parse_transaction` is, cannot slip past the table.
    let surface = format!(
        "{PLANTED_SURFACE}primitives/bsv/sighash.rs\t\t\tpub fn parse_frame(raw: &[u8]) -> Result<RawTransaction>\n"
    );
    let found = doors(&surface);
    assert!(
        found.iter().any(|d| d.name == "parse_frame" && d.reader),
        "a free function returning a FREE_RETURNS type is a reader door: {found:?}"
    );
}

#[test]
fn a_door_that_borrows_its_bytes_for_a_named_lifetime_is_found_as_a_reader_1851() {
    let surface = "a.rs\timpl<'t> SpendingTransactionRef<'t>\t\tpub fn from_bytes(bytes: &'t [u8]) -> crate::Result<Self>\n";
    let found = doors(surface);
    assert!(
        found
            .iter()
            .any(|d| d.name == "SpendingTransactionRef::from_bytes" && d.reader),
        "{found:?}"
    );
}

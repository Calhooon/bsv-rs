//! #802: the checked-in fuzz corpus is what `fuzz/corpus-gen` writes.
//!
//! This binary compiles the generator's own source (`fuzz/corpus-gen/src/main.rs`,
//! as a module), reruns it into a temporary directory and compares the result
//! with `fuzz/corpus/` byte for byte:
//!
//! - every seed the generator writes is checked in under its name with the
//!   same bytes;
//! - every checked-in seed the generator does not write is of a family `KEPT`
//!   names, with that family's count (a seed written by hand for an issue, a
//!   night's merged entry, the sibling's rows, the default-mode target's copy
//!   of `fuzz_script_spend`);
//! - the count per target is `COUNTS`, the empty seeds counted in, as the
//!   generator counts them, and named (`EMPTY`): libFuzzer leaves a file of
//!   no bytes out of the corpus it loads, so its count for the eight targets
//!   holding the nine empty seeds is lower by their empty seeds (two for
//!   `fuzz_auth_messages`, one for each of the others).
//!
//! The sibling's seed rows (`lean-seed-*` of `fuzz_script_spend`) come from a
//! file outside this tree. Without `BSV_SCRIPT_SEED` they are a kept family,
//! counted and not compared; with it (the sibling's `corpus/seed/seed.jsonl`
//! at `tests/sibling/PIN`) they are regenerated and compared too.
//!
//! The generator is rerun once a process, by one test (#909): the Test Suite's
//! runner gives each test a process of its own, and four tests that each asked
//! for the tree reran it four times a cell.
//!
//! Run by the Test Suite's whole run and, on every pull request that is not
//! docs only, by the `fixtures` gate of `checks`.
#![cfg(all(feature = "full", feature = "http"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
#[path = "../fuzz/corpus-gen/src/main.rs"]
mod corpus_gen;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// A corpus: `<target>/<seed name>` to the seed's bytes.
type Tree = BTreeMap<String, Vec<u8>>;

/// A check of the regenerated tree, by its name (#909).
type Check = (&'static str, fn(&Tree));

const ROOT: &str = env!("CARGO_MANIFEST_DIR");

/// A family of checked-in seeds the generator does not write.
#[derive(Clone, Copy)]
enum Family {
    /// Names that start with the text.
    Prefix(&'static str),
    /// A libFuzzer entry merged from a night's artifact (`docs/NIGHTLY.md`):
    /// 40 lower-case hex digits, the SHA-1 of its bytes.
    Merged,
    /// A file of `fuzz_script_spend` under the same name with the same bytes.
    CopyOfScriptSpend,
}

/// `(target, family, count, why it is kept)`. A row whose count moves is a
/// finding: a seed added by hand or merged from a night names itself here.
const KEPT: &[(&str, Family, usize, &str)] = &[
    (
        "fuzz_auth_messages",
        Family::Prefix("known423-"),
        6,
        "#423's known-txids inputs",
    ),
    (
        "fuzz_auth_messages",
        Family::Prefix("label423-"),
        8,
        "#423's label conversions",
    ),
    (
        "fuzz_auth_messages",
        Family::Prefix("response423-"),
        54,
        "#423's strict response parser recordings",
    ),
    (
        "fuzz_auth_messages",
        Family::Prefix("socketio-connect-id"),
        1,
        "#110's CONNECT with an id",
    ),
    (
        "fuzz_auth_messages",
        Family::Prefix("socketio-connect-nan-id"),
        1,
        "#110's id run that is no number",
    ),
    (
        "fuzz_auth_messages",
        Family::Prefix("socketio-event-long-float"),
        1,
        "#285's long float",
    ),
    (
        "fuzz_beef_parser",
        Family::Prefix("issue-844-hand-pushed-entry-amount-unchecked"),
        1,
        "#844's fold, a hand state",
    ),
    (
        "fuzz_beef_parser",
        Family::Prefix("issue-1818-"),
        1,
        "#1818's BUMP position, read as written",
    ),
    (
        "fuzz_transaction_parser",
        Family::Prefix("json_fields_843d7"),
        1,
        "#843d7's JSON fields",
    ),
    (
        "fuzz_cursor_resume",
        Family::Prefix("issue-91-"),
        1,
        "#91's cursor at the last position, two held at one offset",
    ),
    (
        "fuzz_script_spend",
        Family::Merged,
        25,
        "a night's merged entries",
    ),
    (
        "fuzz_script_spend",
        Family::Prefix("lean-seed-"),
        75,
        "the sibling's seed rows, one per family (regenerated under BSV_SCRIPT_SEED)",
    ),
    (
        "fuzz_script_spend_default",
        Family::CopyOfScriptSpend,
        678,
        "fuzz_script_spend's seeds, copied (#398)",
    ),
    (
        "fuzz_script_spend_default",
        Family::Prefix("issue-331-"),
        2,
        "#331's read figure",
    ),
    (
        "fuzz_script_spend_default",
        Family::Prefix("issue-382-"),
        2,
        "#382's splice operands",
    ),
    (
        "fuzz_script_spend_default",
        Family::Prefix("issue-383-"),
        2,
        "#383's shift counts",
    ),
];

/// `(target, seeds checked in, of them empty)`: the generator's count, which
/// takes an empty seed as a seed. libFuzzer loads the non-empty ones.
const COUNTS: &[(&str, usize, usize)] = &[
    ("fuzz_auth_messages", 103, 2),
    ("fuzz_base58", 4, 0),
    ("fuzz_beef_async_reader", 70, 0),
    ("fuzz_beef_parser", 70, 1),
    ("fuzz_bignumber_readers", 78, 1),
    ("fuzz_bip32", 26, 0),
    ("fuzz_bip39", 276, 0),
    ("fuzz_block_checks", 17, 0),
    ("fuzz_broadcast_answers", 104, 0),
    ("fuzz_bsm", 18, 0),
    ("fuzz_chain_primitives", 6, 0),
    ("fuzz_cursor_resume", 20, 0),
    ("fuzz_ecies", 25, 1),
    ("fuzz_endpoint_constructors", 208, 1),
    ("fuzz_host_answer_maps", 7, 0),
    ("fuzz_http_json_responses", 119, 0),
    ("fuzz_identity_lookup_output", 7, 0),
    ("fuzz_identity_token", 8, 0),
    ("fuzz_judge_against_coins", 20, 0),
    ("fuzz_kvstore_global_query", 10, 0),
    ("fuzz_lookup_answer", 32, 0),
    ("fuzz_merkle_path", 22, 0),
    ("fuzz_messages_encrypted", 9, 1),
    ("fuzz_messages_sign_with_wallet", 9, 0),
    ("fuzz_messages_signed", 6, 0),
    ("fuzz_multipart_payment", 7, 0),
    ("fuzz_number_engine", 69, 0),
    ("fuzz_overlay_admin_token", 14, 0),
    ("fuzz_p256_public_key", 22, 0),
    ("fuzz_pushdrop_lock_with_wallet", 19, 0),
    ("fuzz_pushdrop_unlock_owned_wallet", 26, 0),
    ("fuzz_registry_record", 37, 0),
    ("fuzz_script_asm", 28, 0),
    ("fuzz_script_cursor", 10, 0),
    ("fuzz_script_into_source_bytes", 10, 0),
    ("fuzz_script_numbers", 16, 0),
    ("fuzz_script_numbers_long", 4, 0),
    ("fuzz_script_parse_before", 30, 0),
    ("fuzz_script_parser", 128, 1),
    ("fuzz_script_read_in_place", 13, 0),
    ("fuzz_script_spend", 678, 0),
    ("fuzz_script_spend_default", 684, 0),
    ("fuzz_shamir_backup", 15, 0),
    ("fuzz_signature_der", 98, 1),
    ("fuzz_socketio_dispatch", 7, 0),
    ("fuzz_totp_validate", 18, 0),
    ("fuzz_transaction_parser", 8, 0),
    ("fuzz_tx_reader", 12, 0),
    ("fuzz_uhrp_advertisement", 8, 0),
    ("fuzz_uhrp_url", 9, 0),
    ("fuzz_verify_input", 654, 0),
    ("fuzz_websocket_upgrade", 6, 0),
    ("fuzz_wire_decoders", 78, 0),
    ("fuzz_wire_protocol", 24, 0),
];

/// The seeds of no bytes: seven written by the generator, #423's two kept.
const EMPTY: &[&str] = &[
    "fuzz_auth_messages/known423-1",
    "fuzz_auth_messages/response423-truncated_0",
    "fuzz_beef_parser/door-Truncated-bad_index-0-0",
    "fuzz_bignumber_readers/bytes-zero",
    "fuzz_ecies/plain-0",
    "fuzz_endpoint_constructors/empty",
    "fuzz_messages_encrypted/plain-0",
    "fuzz_script_parser/script-valid-472",
    "fuzz_signature_der/842-reader-empty",
];

fn read_tree(base: &Path) -> Tree {
    let mut tree = Tree::new();
    for target in fs::read_dir(base).unwrap() {
        let target = target.unwrap();
        if !target.file_type().unwrap().is_dir() {
            continue;
        }
        let name = target.file_name().into_string().unwrap();
        for seed in fs::read_dir(target.path()).unwrap() {
            let seed = seed.unwrap();
            let seed_name = seed.file_name().into_string().unwrap();
            tree.insert(
                format!("{name}/{seed_name}"),
                fs::read(seed.path()).unwrap(),
            );
        }
    }
    tree
}

/// The sibling's seed file, only when the caller names it.
fn sibling() -> Option<PathBuf> {
    std::env::var_os("BSV_SCRIPT_SEED").map(PathBuf::from)
}

/// One rerun of the generator per process, read back and removed. The Test Suite's runner
/// gives each test a process of its own, so one test alone asks for it (#909) and hands the
/// tree to every check that reads it.
fn generated() -> &'static Tree {
    static TREE: OnceLock<Tree> = OnceLock::new();
    TREE.get_or_init(|| {
        let out = std::env::temp_dir().join(format!(
            "bsv-rs-fuzz-corpus-regenerates-802-{}",
            std::process::id()
        ));
        drop(fs::remove_dir_all(&out));
        if let Some(path) = sibling() {
            assert!(
                path.is_file(),
                "BSV_SCRIPT_SEED names {}, which is no file",
                path.display()
            );
        }
        corpus_gen::generate(Path::new(ROOT), &out, sibling().as_deref(), None);
        let tree = read_tree(&out);
        fs::remove_dir_all(&out).unwrap();
        tree
    })
}

fn checked_in() -> Tree {
    read_tree(&Path::new(ROOT).join("fuzz/corpus"))
}

fn is_merged(name: &str) -> bool {
    name.len() == 40 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Every way `checked_in` is not the generator's output beside the kept
/// families; empty when it is.
fn refusals(generated: &Tree, checked_in: &Tree, lean_regenerated: bool) -> Vec<String> {
    let mut out = Vec::new();
    for (path, bytes) in generated {
        match checked_in.get(path) {
            None => out.push(format!(
                "{path}: written by corpus-gen ({} bytes), not checked in",
                bytes.len()
            )),
            Some(held) if held != bytes => out.push(format!(
                "{path}: checked in with {} bytes, corpus-gen writes {} (differing at byte {})",
                held.len(),
                bytes.len(),
                held.iter()
                    .zip(bytes)
                    .position(|(a, b)| a != b)
                    .unwrap_or_else(|| held.len().min(bytes.len()))
            )),
            Some(_) => {}
        }
    }
    let mut found = vec![0usize; KEPT.len()];
    for (path, bytes) in checked_in {
        if generated.contains_key(path) {
            continue;
        }
        let (target, name) = path.split_once('/').unwrap();
        let row = KEPT.iter().position(|(t, family, _, _)| {
            *t == target
                && match family {
                    Family::Prefix(prefix) => name.starts_with(prefix),
                    Family::Merged => is_merged(name),
                    Family::CopyOfScriptSpend => {
                        checked_in.get(&format!("fuzz_script_spend/{name}")) == Some(bytes)
                    }
                }
        });
        match row {
            Some(i) => found[i] += 1,
            None => out.push(format!(
                "{path}: checked in, not written by corpus-gen and of no kept family"
            )),
        }
    }
    for (i, (target, family, count, why)) in KEPT.iter().enumerate() {
        let lean = matches!(family, Family::Prefix("lean-seed-"));
        let expected = if lean && lean_regenerated { 0 } else { *count };
        if found[i] != expected {
            out.push(format!(
                "{target}: {} kept seeds of the family `{why}`, {expected} listed",
                found[i]
            ));
        }
    }
    out
}

/// `(seeds, of them empty)` per target.
fn counts(tree: &Tree) -> BTreeMap<&str, (usize, usize)> {
    let mut out: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (path, bytes) in tree {
        let entry = out.entry(path.split_once('/').unwrap().0).or_default();
        entry.0 += 1;
        entry.1 += usize::from(bytes.is_empty());
    }
    out
}

/// The one test that reruns the generator (#909): the four checks that read its tree run here
/// one after another on one rerun, each under its own name, and every one that fails is named
/// (a failed check's own message is printed above by the panic hook). Until #909 each was a
/// test of its own, and under a runner that gives each test a process the generator ran four
/// times a cell.
#[test]
fn the_checked_in_corpus_is_what_corpus_gen_writes_byte_for_byte_802() {
    let generated = generated();
    let checks: [Check; 4] = [
        (
            "the_checked_in_corpus_is_what_corpus_gen_writes",
            the_checked_in_corpus_is_what_corpus_gen_writes,
        ),
        (
            "the_generator_runs_past_a_recorded_table_among_the_wire_message_files",
            the_generator_runs_past_a_recorded_table_among_the_wire_message_files,
        ),
        (
            "the_seed_counts_take_the_empty_seeds_in_and_name_them",
            the_seed_counts_take_the_empty_seeds_in_and_name_them,
        ),
        (
            "a_seed_edited_missing_or_unlisted_is_refused_naming_it",
            a_seed_edited_missing_or_unlisted_is_refused_naming_it,
        ),
    ];
    let failed = failing(&checks, generated);
    assert!(
        failed.is_empty(),
        "{} of {} checks of the regenerated corpus failed: {failed:?}",
        failed.len(),
        checks.len()
    );
}

/// The names of the checks that fail on `tree`, every check run.
fn failing(checks: &[Check], tree: &Tree) -> Vec<&'static str> {
    checks
        .iter()
        .filter(|(_, check)| std::panic::catch_unwind(|| check(tree)).is_err())
        .map(|(name, _)| *name)
        .collect()
}

fn the_checked_in_corpus_is_what_corpus_gen_writes(generated: &Tree) {
    let refused = refusals(generated, &checked_in(), sibling().is_some());
    assert!(
        refused.is_empty(),
        "fuzz/corpus is not what fuzz/corpus-gen writes ({} differences; rerun \
         `cargo run --release --manifest-path fuzz/corpus-gen/Cargo.toml` and commit, or list \
         a seed kept by hand in KEPT):\n{}",
        refused.len(),
        refused.join("\n")
    );
}

/// The finding the gate met on its base: the generator stopped at a file of
/// `tests/vectors/wallet_wire/` that is a recorded table and no message file
/// (`bounds_473.json`, no `wire` member), so no target after the BEEF ones was
/// rewritten by a whole run.
fn the_generator_runs_past_a_recorded_table_among_the_wire_message_files(generated: &Tree) {
    let dir = Path::new(ROOT).join("tests/vectors/wallet_wire");
    let tables = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .filter(|p| {
            let value: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap();
            !value["wire"].is_string()
        })
        .count();
    assert!(tables > 0, "the premise: the directory holds a table");
    let per_target = counts(generated);
    // The targets written after the wire files are read, the last among them.
    for target in [
        "fuzz_wire_decoders",
        "fuzz_http_json_responses",
        "fuzz_wire_protocol",
        "fuzz_verify_input",
    ] {
        assert!(
            per_target.get(target).is_some_and(|(seeds, _)| *seeds > 0),
            "{target}: no seed written"
        );
    }
    // A table seeds nothing: every seed of the wire files names a message file.
    for path in generated.keys() {
        for table in ["bounds_473", "call_code_callcode", "originator_338"] {
            assert!(!path.contains(table), "{path}: seeded from a table");
        }
    }
}

fn the_seed_counts_take_the_empty_seeds_in_and_name_them(generated: &Tree) {
    let held = checked_in();
    let per_target = counts(&held);
    let listed: BTreeMap<&str, (usize, usize)> =
        COUNTS.iter().map(|(t, n, e)| (*t, (*n, *e))).collect();
    assert_eq!(
        per_target, listed,
        "the seeds checked in per target (seeds, of them empty)"
    );
    let empty: Vec<&str> = held
        .iter()
        .filter(|(_, bytes)| bytes.is_empty())
        .map(|(path, _)| path.as_str())
        .collect();
    assert_eq!(empty, EMPTY);
    // Seven are the generator's own, counted in by its report; #423's two are kept.
    let written: Vec<&str> = EMPTY
        .iter()
        .copied()
        .filter(|path| generated.get(*path).is_some_and(Vec::is_empty))
        .collect();
    assert_eq!(
        written,
        [
            "fuzz_beef_parser/door-Truncated-bad_index-0-0",
            "fuzz_bignumber_readers/bytes-zero",
            "fuzz_ecies/plain-0",
            "fuzz_endpoint_constructors/empty",
            "fuzz_messages_encrypted/plain-0",
            "fuzz_script_parser/script-valid-472",
            "fuzz_signature_der/842-reader-empty",
        ]
    );
    // The fuzz crate's targets and the corpus directories are the same set.
    let manifest = fs::read_to_string(Path::new(ROOT).join("fuzz/Cargo.toml")).unwrap();
    for (target, _, _) in COUNTS {
        assert!(
            manifest.contains(&format!("name = \"{target}\"")),
            "{target}: a corpus of no target"
        );
    }
}

fn a_seed_edited_missing_or_unlisted_is_refused_naming_it(generated: &Tree) {
    let held = checked_in();
    let lean = sibling().is_some();
    assert_eq!(refusals(generated, &held, lean), Vec::<String>::new());

    // One byte of a seed the generator writes.
    let mut edited = held.clone();
    edited.get_mut("fuzz_base58/hex").unwrap()[3] ^= 1;
    assert_eq!(
        refusals(generated, &edited, lean),
        ["fuzz_base58/hex: checked in with 8 bytes, corpus-gen writes 8 (differing at byte 3)"]
    );

    // A seed cut short, and an empty seed given a byte.
    let mut cut = held.clone();
    cut.get_mut("fuzz_base58/hex").unwrap().pop();
    cut.get_mut("fuzz_ecies/plain-0").unwrap().push(0);
    assert_eq!(
        refusals(generated, &cut, lean),
        [
            "fuzz_base58/hex: checked in with 7 bytes, corpus-gen writes 8 (differing at byte 7)",
            "fuzz_ecies/plain-0: checked in with 1 bytes, corpus-gen writes 0 (differing at byte 0)",
        ]
    );

    // A seed the generator writes, removed.
    let mut missing = held.clone();
    missing.remove("fuzz_verify_input/refused-truncated");
    assert_eq!(
        refusals(generated, &missing, lean),
        ["fuzz_verify_input/refused-truncated: written by corpus-gen (68 bytes), not checked in"]
    );

    // A seed of no family: one the generator stopped writing, or one added by hand.
    let mut stale = held.clone();
    stale.insert("fuzz_base58/an-old-name".into(), vec![1]);
    assert_eq!(
        refusals(generated, &stale, lean),
        ["fuzz_base58/an-old-name: checked in, not written by corpus-gen and of no kept family"]
    );

    // A kept family that grew: a merged entry not counted in.
    let mut merged = held.clone();
    merged.insert(
        format!("fuzz_script_spend/{}", "0".repeat(40)),
        vec![6, 0, 0],
    );
    assert_eq!(
        refusals(generated, &merged, lean),
        ["fuzz_script_spend: 26 kept seeds of the family `a night's merged entries`, 25 listed"]
    );

    // The default-mode target's copy edited apart from its source.
    let mut apart = held;
    apart
        .get_mut("fuzz_script_spend_default/script_valid-0")
        .unwrap()
        .push(0);
    let refused = refusals(generated, &apart, lean);
    assert_eq!(
        refused,
        [
            "fuzz_script_spend_default/script_valid-0: checked in, not written by corpus-gen and of no kept family",
            "fuzz_script_spend_default: 677 kept seeds of the family `fuzz_script_spend's seeds, copied (#398)`, 678 listed",
        ]
    );
}

/// A pull request's Test Suite runs the binaries its change reaches by module;
/// a change to `fuzz/corpus/`, to the generator or to a vector names none, so
/// the `fixtures` gate of `checks` runs this binary by name.
#[test]
fn the_fixtures_gate_of_checks_runs_this_binary_802() {
    let ci = fs::read_to_string(Path::new(ROOT).join(".github/workflows/ci.yml"))
        .unwrap()
        .replace("\r\n", "\n");
    let gate = gate_step(&ci).expect("ci.yml: the `checks` job has no step `id: fixtures`");
    assert_eq!(gate_refusals(gate), Vec::<String>::new());

    let line = "          cargo test --features \"full,http\" --test fuzz_corpus_regenerates_802 --locked\n";
    assert!(ci.contains(line));
    for (planted, refusal) in [
        (
            ci.replacen(line, "", 1),
            "the `fixtures` gate does not run `--test fuzz_corpus_regenerates_802`",
        ),
        (
            ci.replacen(
                line,
                &line.replacen("          cargo", "          # cargo", 1),
                1,
            ),
            "the `fixtures` gate does not run `--test fuzz_corpus_regenerates_802`",
        ),
        (
            ci.replacen(line, &line.replacen("--locked", "--locked || true", 1), 1),
            "the `fixtures` gate absorbs the corpus comparison's failure",
        ),
        (
            ci.replacen(line, &line.replacen("--locked", "--locked --no-run", 1), 1),
            "the `fixtures` gate builds the corpus comparison without running it",
        ),
        (
            ci.replacen(
                line,
                &line.replacen("--locked", "--locked -- --ignored", 1),
                1,
            ),
            "the `fixtures` gate hands the corpus comparison a filter",
        ),
    ] {
        let gate = gate_step(&planted).unwrap();
        assert_eq!(gate_refusals(gate), [refusal]);
    }
}

/// The `fixtures` step of `ci.yml`: from its `- name:` line to the next step's.
fn gate_step(ci: &str) -> Option<&str> {
    let id = ci.find("\n        id: fixtures\n")?;
    let start = ci[..id].rfind("\n      - ")? + 1;
    let end = ci[id..]
        .find("\n      - ")
        .map_or(ci.len(), |next| id + next + 1);
    Some(&ci[start..end])
}

fn gate_refusals(step: &str) -> Vec<String> {
    let commands: Vec<&str> = step
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter(|l| l.contains("--test fuzz_corpus_regenerates_802"))
        .collect();
    let [command] = commands[..] else {
        return vec![
            "the `fixtures` gate does not run `--test fuzz_corpus_regenerates_802`".into(),
        ];
    };
    let mut out = Vec::new();
    // The feature set is the one `--features "full,http"`, wherever it stands among the
    // options (#909: read at the command's head, it named a test name put ahead of it too).
    let words: Vec<&str> = command.split_whitespace().collect();
    let sets: Vec<&str> = words
        .windows(2)
        .filter(|pair| pair[0] == "--features")
        .map(|pair| pair[1])
        .collect();
    let other = words.iter().any(|word| {
        word.starts_with("--features=")
            || *word == "--all-features"
            || *word == "--no-default-features"
    });
    if !command.starts_with("cargo test ") || sets != ["\"full,http\""] || other {
        out.push("the `fixtures` gate runs the corpus comparison on another feature set".into());
    }
    if command.contains("||") || command.contains(';') || command.contains("&&") {
        out.push("the `fixtures` gate absorbs the corpus comparison's failure".into());
    }
    if command.contains("--no-run") {
        out.push("the `fixtures` gate builds the corpus comparison without running it".into());
    }
    if command.contains(" -- ") || names_a_test(command) {
        out.push("the `fixtures` gate hands the corpus comparison a filter".into());
    }
    out
}

/// Whether the `cargo test` command hands cargo a test name: a word ahead of any `--` and of
/// any separator that is neither an option nor an option's value (#909). libtest runs the
/// tests of that name alone, so the gate would pass on a corpus the others refuse. An option
/// this list does not know to take a value has its value read as a name: a refusal, not a
/// pass.
fn names_a_test(command: &str) -> bool {
    const TAKE_A_VALUE: &[&str] = &[
        "--features",
        "--test",
        "--manifest-path",
        "--target-dir",
        "--target",
        "--profile",
        "--package",
        "-p",
        "--jobs",
        "-j",
        "--config",
        "--color",
        "--message-format",
        "-Z",
    ];
    let own = [";", "&&", "||"]
        .iter()
        .filter_map(|separator| command.find(separator))
        .min()
        .map_or(command, |end| &command[..end]);
    let mut words = own
        .strip_prefix("cargo test")
        .unwrap_or(own)
        .split_whitespace();
    while let Some(word) = words.next() {
        if word == "--" {
            return false;
        }
        if !word.starts_with('-') {
            return true;
        }
        if TAKE_A_VALUE.contains(&word) {
            words.next();
        }
    }
    false
}

/// Every arm of the gate's own check is reached by a plant (#909, from the read of the gate):
/// until then no planted line reached the feature set's arm, the `;` and `&&` halves of the
/// absorbed failure's, or a test name handed to `cargo test` ahead of `--`, which the check
/// did not read at all (libtest would run the tests of that name alone, and the gate would
/// pass on a corpus the other tests refuse).
#[test]
fn every_arm_of_the_gates_own_check_is_reached_by_a_plant_909() {
    let ci = fs::read_to_string(Path::new(ROOT).join(".github/workflows/ci.yml"))
        .unwrap()
        .replace("\r\n", "\n");
    let gate = gate_step(&ci).expect("ci.yml: the `checks` job has no step `id: fixtures`");
    let line = gate
        .lines()
        .find(|l| !l.trim().starts_with('#') && l.contains("--test fuzz_corpus_regenerates_802"))
        .expect("the gate's line");
    assert_eq!(gate_refusals(gate), Vec::<String>::new());
    let filter = "the `fixtures` gate hands the corpus comparison a filter";
    let absorbed = "the `fixtures` gate absorbs the corpus comparison's failure";
    let features = "the `fixtures` gate runs the corpus comparison on another feature set";
    for (from, to, refusal) in [
        // a test name ahead of `--`, after the options and among them
        ("--locked", "--locked the_seed_counts", filter),
        (
            "cargo test --features",
            "cargo test the_seed_counts --features",
            filter,
        ),
        (
            "--test fuzz_corpus_regenerates_802",
            "--test fuzz_corpus_regenerates_802 a_seed",
            filter,
        ),
        // the feature set
        ("--features \"full,http\"", "--features \"full\"", features),
        ("--features \"full,http\"", "--all-features", features),
        // each separator that lets a later command decide the line's exit
        ("--locked", "--locked; echo compared", absorbed),
        ("--locked", "--locked && echo compared", absorbed),
        ("--locked", "--locked || echo compared", absorbed),
        // a second spelling of a feature set beside the one asked for
        ("--locked", "--locked --all-features", features),
        ("--locked", "--locked --no-default-features", features),
        ("--locked", "--locked --features=dhat-profiling", features),
        ("--locked", "--locked --features dhat-profiling", features),
    ] {
        let planted = line.replacen(from, to, 1);
        assert_ne!(planted, line, "{from}");
        assert_eq!(
            gate_refusals(&gate.replacen(line, &planted, 1)),
            [refusal],
            "{}",
            planted.trim()
        );
    }
}

/// The generator is rerun by one test alone (#909, from the read of the gate): the Test
/// Suite's runner gives each test a process of its own, so the four tests that each asked
/// for the generated tree reran the generator four times a cell, the `OnceLock` holding it
/// for one process. This file's source is read for the `#[test]` functions that name the
/// rerun; a test that reaches the rerun through a helper of its own is not seen.
#[test]
fn the_generator_is_rerun_by_one_test_alone_909() {
    let source = fs::read_to_string(Path::new(ROOT).join("tests/fuzz_corpus_regenerates_802.rs"))
        .unwrap()
        .replace("\r\n", "\n");
    let rerun = concat!("generated", "()");
    let asking: Vec<&str> = source
        .split("\n#[test]\nfn ")
        .skip(1)
        .filter(|test| test.split("\n}\n").next().unwrap().contains(rerun))
        .map(|test| test.split('(').next().unwrap())
        .collect();
    assert_eq!(
        asking,
        ["the_checked_in_corpus_is_what_corpus_gen_writes_byte_for_byte_802"],
        "the tests that rerun the generator, each in a process of its own under nextest"
    );
    // that one test runs every check and names each that fails: of a check that holds and
    // one planted to fail (its message is printed above), the failed one alone is named
    let checks: [Check; 3] = [
        ("holds", |_| {}),
        ("fails", |_| panic!("planted: a check that fails (#909)")),
        ("holds too", |_| {}),
    ];
    assert_eq!(failing(&checks, &Tree::new()), ["fails"]);
}

//! The specification's wire, merkle and chain corpora, judged row by row (#1840).
//!
//! `corpus/wire`, `corpus/merkle` and `corpus/chain` of the specification are read at the commit
//! `tests/sibling/PIN` names, from the checkout `$BSV_SPEC_DIR` names, never copied. The rows of
//! [`JUDGED`] are judged by this crate's public functions; every other row is counted by file and
//! kind in [`WAITING`], beside what it asks that no public function answers from the row, and the
//! change that adds a function moves its rows from the one table to the other. A row that
//! disappears, a kind neither table holds and a wire difference [`NAMED`] does not hold are red,
//! and so is a named difference that no longer occurs.
//!
//! The wire files hold inputs alone: their answers are the specification's own column at the same
//! commit ([`COLUMN`]), matched by `id`. The rules behind the merkle and chain rows are SV Node's
//! at v1.2.3: `src/consensus/merkle.cpp:247-282` (the root and the mutation), `:291-310` and
//! `:210-213` (a transaction's place in its block: the side taken at each level, and the equal pair),
//! `src/validation.cpp:5769-5781` (the header's root, then the mutation), `src/pow.cpp:22-297`
//! (the next work and the target), `src/block_index.h:720-737` (the median time past),
//! `src/validation.cpp:5933-5975` (a header in its context), `:2252-2263` (the subsidy),
//! `:5749-5901` (a block by itself), `:6039-6104` (in its context), `:3655-3667` (what its
//! coinbase pays) and
//! `:227-247,519-639,2552-2664` (the transaction checks), and `src/coins.cpp:50-65` with
//! `src/script/script.h:260-277` (the outputs a transaction adds to the unspent set).
//!
//! With `BSV_SPEC_DIR` unset the test says SKIP and judges nothing: no default path is tried,
//! because a working clone of the specification stands at a commit of its own. The `vectors`
//! step of `ci.yml` and the gate of that name refuse a run without it, and
//! `the_vectors_step_reads_the_corpora` holds that wiring.
#![cfg(all(feature = "block", feature = "transaction"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use bsv_rs::block::{
    block_merkle_root, block_subsidy, check_block, check_block_in_context, check_coinbase_value,
    check_header_in_context, check_proof_of_work, median_time_past, merkle_root,
    merkle_root_of_subtrees, next_work_required, BlockHeader, BlockRefusal, ChainParams,
    CompactTarget, DifficultyError, HeaderAncestry, HeaderContextRefusal, HeaderLink, MerkleRoot,
    MerkleRootBuilder, SubtreeError,
};
use bsv_rs::primitives::hash::sha256;
use bsv_rs::primitives::{from_hex, to_hex, Hash32, Reader, U256};
use bsv_rs::script::{
    is_unspendable_output, LockingScript, NotJudgedCause, ProtocolEra, UnlockingScript, Word,
};
use bsv_rs::transaction::{
    check_coinbase_transaction, check_inputs, check_regular_transaction, is_final, Beef, CoinFacts,
    CoinOrigin, InputRefusal, JudgeRefusal, MerkleHash, MerklePath, SpendContext,
    SpendingTransaction, Transaction, TransactionInput, TransactionOutput, TxFormat, Txid,
};
use serde_json::value::RawValue;
use serde_json::Value;

#[path = "support/parsed_tx.rs"]
mod parsed_tx;
use parsed_tx::parsed_tx;

// ============================================================================
// What is judged, what waits, and the wire differences
// ============================================================================

/// The specification's answers for the wire files, one line a row.
const COLUMN: &str = "docs/records/20261015-110609-s7-86-wire-views-s1-spec.jsonl";

const EF: &str = "corpus/wire/ef.jsonl";
const BUMP: &str = "corpus/wire/bump.jsonl";
const BEEF: &str = "corpus/wire/beef.jsonl";
const ATOMIC: &str = "corpus/wire/atomic-beef.jsonl";
const TSC: &str = "corpus/wire/tsc.jsonl";
const SUBTREE: &str = "corpus/merkle/subtree-vectors.jsonl";
const PATHS: &str = "corpus/chain/merkle/2026-10-13-mainnet-paths.jsonl";
const BLOCKS: &str = "corpus/chain/merkle/2026-10-15-mainnet-blocks.jsonl";
const HEADERS: &str = "corpus/chain/headers/mainnet.jsonl";
const BLOCK: &str = "corpus/chain/block/block.jsonl";
const FINALITY: &str = "corpus/chain/finality/finality.jsonl";
const UTXO: &str = "corpus/chain/utxo/utxo.jsonl";
const ERAS: &str = "corpus/chain/eras/eras.jsonl";

/// A count of rows by file and kind; a file whose rows are of one kind has the kind `""`.
type Counts = BTreeMap<(&'static str, String), usize>;

/// The rows judged, by file and kind.
const JUDGED: &[(&str, &str, usize)] = &[
    (EF, "", 24),
    (BUMP, "", 35),
    (BEEF, "", 33),
    (ATOMIC, "", 30),
    (TSC, "", 28),
    (SUBTREE, "", 153),
    (PATHS, "", 3),
    (BLOCKS, "", 8),
    (HEADERS, "", 4_233),
    (BLOCK, "pow", 6),
    (BLOCK, "compact", 5),
    (BLOCK, "nextwork", 14),
    (BLOCK, "context-header", 10),
    (BLOCK, "subsidy", 5),
    (BLOCK, "block", 29),
    (BLOCK, "context-block", 16),
    (BLOCK, "coinbase-amount", 2),
    (FINALITY, "median", 7),
    (FINALITY, "finality", 19),
    (FINALITY, "tip", 16),
    (FINALITY, "block", 11),
    (
        UTXO,
        "apply",
        UTXO_REFUSALS + UTXO_SETS_JUDGED + ENTRY_VERDICTS,
    ),
    (UTXO, "fee", 7),
    (UTXO, "inputs", 2),
    (ERAS, "regtest-bits", 1),
    (ERAS, "version", 11),
    (ERAS, "lock-cutoff", 4),
    (ERAS, "era", 4),
];
const JUDGED_ROWS: usize = 4_771;

/// The rows not judged, by file and kind (`eras.jsonl` names its kind `case`), each kind under
/// what its rows ask that no public function of this crate answers from the row. A function named
/// there answers a part of the row, which waits all the same.
const WAITING: &[(&str, &str, usize)] = &[
    // [`BLOCKS_NOT_ASKED`]'s three
    (BLOCK, "block", 3),
    // whether a block's transactions stand after those they spend
    (BLOCK, "ttor", 5),
    // [`BLOCKS_NOT_ASKED`]'s two
    (FINALITY, "block", 2),
    // whether a held transaction has expired
    (FINALITY, "expiry", 6),
    // the fee between two totals, or its refusal; `Transaction::get_fee` answers a transaction's
    // fee, and 0 where the outputs exceed the inputs
    (FINALITY, "fee", 9),
    // the lock-time flags at a height
    (FINALITY, "flags", 3),
    // `median/configured-span` and `median/zero-span-total-extension`: a median over 3 headers and
    // over none, where `median_time_past` reads the newest 11; `median/empty-total-extension`: the median of
    // no header, where it needs one
    (FINALITY, "median", 3),
    // whether a non-final transaction is held; `median_time_past` answers the cutoff where it is
    // the median
    (FINALITY, "mempool", 11),
    // whether the relative locks of the sequences are met
    (FINALITY, "sequence", 27),
    // what [`NOT_ASKED`] lists; the unspent set after three of them is held to
    // `is_unspendable_output` all the same ([`UTXO_SETS`])
    (UTXO, "apply", 14),
    // [`NOT_ASKED`]'s two: a total no coins reach
    (UTXO, "fee", 2),
    // whether a block at a height may repeat an unspent transaction
    (ERAS, "bip30", 9),
    // the verdict on a block that repeats one
    (ERAS, "bip30-connect", 2),
    // the size of a block, the bound it is held to and the fork's flag at a height
    (ERAS, "uahf-size", 4),
    // which rule the next work follows; `next_work_required` follows it and answers the bits
    (ERAS, "work-path", 3),
];
const WAITING_ROWS: usize = 103;

/// The blocks not asked: each row changes what SV Node fixes, and its answer with it.
const BLOCKS_NOT_ASKED: &[(&str, &[&str])] = &[
    (
        "the row turns the check of the merkle root off",
        &["block/merkle-disabled"],
    ),
    (
        "the row lowers the 20,000 signature operations of a megabyte, and its answer asks for \
         that; `tests/block_checks_1849.rs` holds the node's own number",
        &[
            "block/sigops-above-cap",
            "block/sigops-before-next-structure",
        ],
    ),
    (
        "the row gives no height CSV is active at",
        &["block/absent-csv-unresolved"],
    ),
    (
        "the row's median is over 3 headers, where the node's is over 11",
        &["block/configured-span"],
    ),
];

/// The `apply` rows whose refusal the transaction checks give, reason and all.
const UTXO_REFUSALS: usize = 17;
/// The `apply` rows that carry the unspent set after their transaction: every one is held to
/// `is_unspendable_output`, which says the outputs the set leaves out.
const UTXO_SETS: usize = 39;
/// Those of them judged whole, the fee by the transaction checks: 32 regular transactions and
/// the 4 coinbases of `coinbase-add`. The other 3 are on the list of [`NOT_ASKED`].
const UTXO_SETS_JUDGED: usize = 36;
/// The rows of `utxo.jsonl` the transaction checks are not asked, or give no verdict on.
const NOT_ASKED: &[(&str, &[&str])] = &[
    (
        "the verdict is a script's, under a word for a coin from before Genesis",
        &["scripts/return-coin-height-9"],
    ),
    (
        "the verdict is a script's, under a word for a spend from before Genesis",
        &["scripts/real-p2pkh-bad-signature"],
    ),
    (
        "the verdict is a script's, of a coin that is in no block, spent in a block",
        &["scripts/mempool-tip-before-genesis"],
    ),
    (
        "the verdict is a script's, under a policy limit of the node's that the row sets",
        &["scripts/resource-selector-False"],
    ),
    (
        "the verdict is a script's, under a flag word the row names itself",
        &["scripts/explicit-word-128"],
    ),
    (
        "the row refuses a coin written over an unspent one",
        &["overwrite/regular-precondition"],
    ),
    (
        "the coin is frozen, on a list the caller holds",
        &[
            "frozen/block",
            "frozen/admission",
            "order/frozen-before-maturity-value",
        ],
    ),
    (
        "the row changes a maturity of the node's, and its answer with it",
        &["coinbase/config-2-depth-2", "confiscation/config-2-depth-2"],
    ),
    (
        "no coins `check_inputs` takes have the total of the row",
        &["fee-stage/max-plus-one", "fee-stage/negative-input"],
    ),
    (
        "a confiscation transaction, answered `ConfiscationNotJudged`",
        &[
            "confiscation-tx/invalid-contents",
            "confiscation-tx/not-whitelisted",
            "confiscation-tx/whitelisted-bypass",
        ],
    ),
];

/// The `apply` rows `SpendingTransaction::judge_against_coins` decides (#1848): the coins and
/// the scripts of a spend in a block from Genesis on, whose coins are all in blocks from Genesis
/// on. Each answers the row's fee or the row's refusal.
const ENTRY_DECIDES: &[&str] = &[
    "coinbase/depth-99",
    "coinbase/depth-100",
    "coinbase/depth-101",
    "confiscation/depth-999",
    "confiscation/depth-1000",
    "confiscation/depth-1001",
    "order/coinbase-before-confiscation",
    "scripts/true",
    "scripts/false",
    "scripts/number-equal",
    "scripts/number-unequal",
    "scripts/return-coin-height-10",
    "scripts/return-coin-height-20",
    "scripts/resource-selector-True",
];
/// Those of [`ENTRY_DECIDES`] whose verdict is a script's, judged by the entry alone.
const ENTRY_VERDICTS: usize = 2;
/// The `apply` rows of a spend in a block from Genesis on that spends a coin from before it,
/// which the entry answers `JudgeRefusal::Word` with `NotJudgedCause::PreGenesisCoin`: they wait
/// for the block and standard words of such a coin. The first 12 ask the coins' rules or a
/// script's verdict; the 7 after them ask the unspent set after the transaction too.
const ENTRY_BEFORE_GENESIS: &[&str] = &[
    "value/input-0",
    "value/input-1",
    "value/input-2099999999999999",
    "value/input-2100000000000000",
    "value/input-2100000000000001",
    "value/input--2",
    "value/aggregate-2100000000000000",
    "value/aggregate-2100000000000001",
    "value/equal-max-values",
    "value/below-output",
    "fee/policy-ceiling-ignored",
    "scripts/return-coin-height-9",
    "outputs/return-height-10",
    "outputs/false-return-height-10",
    "outputs/true-height-10",
    "outputs/return-height-20",
    "outputs/false-return-height-20",
    "outputs/true-height-20",
    "outputs/oversized-height-10",
];
/// Every other `apply` row, by the rule that leaves it out of the entry.
const ENTRY_LEFT_OUT: &[(&str, &[&str])] = &[
    (
        "an input has no coin, or the row gives more coins than inputs: the entry takes one coin \
         for each input, and `check_inputs` answers a missing one",
        &[
            "availability/missing",
            "availability/spent",
            "structure/duplicate-input",
            "overwrite/regular-precondition",
        ],
    ),
    (
        "the transaction is refused before its coins are asked, by `check_regular_transaction`",
        &[
            "structure/output-2100000000000001",
            "structure/output-18446744073709551615",
        ],
    ),
    (
        "the transaction is a coinbase, which spends no coin",
        &[
            "coinbase-add/height-9",
            "coinbase-add/height-10",
            "coinbase-add/height-20",
            "coinbase-add/overwrite-undo-loss",
        ],
    ),
    (
        "the row holds a list of frozen coins or of confiscation transactions, the caller's",
        &[
            "availability/precedes-frozen",
            "frozen/block",
            "frozen/admission",
            "frozen/policy-only-block",
            "order/frozen-before-maturity-value",
            "order/earlier-value-before-later-frozen",
            "confiscation-tx/invalid-contents",
            "confiscation-tx/not-whitelisted",
            "confiscation-tx/whitelisted-bypass",
        ],
    ),
    (
        "the row changes a maturity of the node's",
        &[
            "coinbase/future-height",
            "coinbase/config-2-depth-1",
            "coinbase/config-2-depth-2",
            "confiscation/config-2-depth-1",
            "confiscation/config-2-depth-2",
        ],
    ),
    (
        "the spend is in a block from before Genesis",
        &[
            "outputs/return-height-9",
            "outputs/false-return-height-9",
            "outputs/true-height-9",
            "outputs/oversized-height-9",
            "scripts/real-p2pkh",
            "scripts/real-p2pkh-bad-signature",
        ],
    ),
    (
        "the spend's height is not the height after the row's tip",
        &[
            "outputs/mempool-stored-height",
            "scripts/mempool-tip-before-genesis",
        ],
    ),
    (
        "a coin that is in no block, spent in a block: the entry answers `UnminedInBlock`",
        &["scripts/return-coin-height-2147483647"],
    ),
    (
        "the row sets a policy limit of the node's",
        &["scripts/resource-selector-False"],
    ),
    (
        "the row names its own flag word",
        &["scripts/explicit-word-0", "scripts/explicit-word-128"],
    ),
];
/// The rows of `ef.jsonl` as `SpendingTransaction::from_plain_or_extended` reads them: extended,
/// plain, refused.
const ENTRY_READS: [usize; 3] = [19, 1, 4];

/// The mainnet headers whose `nBits` the rule answers, and those it answers
/// [`DifficultyError::MissingAncestor`] for, the file holding no ancestor it reads.
const NEXT_BITS_ANSWERED: usize = 3_921;
const NEXT_BITS_MISSING_ANCESTOR: usize = 312;

/// What [`check_header_in_context`] answers for the mainnet headers, none of them refused: those
/// it passes; those whose context the file does not hold whole; those that pass the time rules
/// where their eleven ancestors are in the file; and those that pass the version rule. The genesis
/// has no parent and is asked the version alone.
const IN_CONTEXT: InContext = InContext {
    passed: 3_920,
    missing_ancestor: 312,
    time_alone: 4_199,
    version_alone: 4_233,
};

/// The counts of [`IN_CONTEXT`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct InContext {
    passed: usize,
    missing_ancestor: usize,
    time_alone: usize,
    version_alone: usize,
}

/// How this crate's answer to a wire row differs from the specification's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Difference {
    /// The file is refused at the read.
    Refused,
    /// The file is read the same and judged not valid.
    NotValid,
    /// The file is read the same and written back as the same bytes in another order.
    Reordered,
    /// The file is read and judged the same, and what is written is the subject's ancestry alone.
    AncestryAlone,
    /// The file is read and judged the same, and nothing is written: its subject is missing.
    Unwritten,
    /// The subject's place in its block is not the index of the column.
    Place,
}

/// The wire rows this crate answers differently, each group with its reason.
const NAMED: &[(Difference, &str, &[&str])] = &[
    (
        Difference::Refused,
        "a BUMP whose height does not fit 32 bits is refused",
        &["bump-031"],
    ),
    (
        Difference::NotValid,
        "a txid-only entry that no BUMP proves does not make a valid BEEF",
        &["beef-025"],
    ),
    (
        Difference::Reordered,
        "a BUMP level is written by ascending offset and a BEEF's parents before their children",
        &[
            "bump-002",
            "bump-003",
            "bump-004",
            "bump-005",
            "bump-006",
            "bump-007",
            "bump-008",
            "bump-009",
            "bump-010",
            "bump-011",
            "bump-012",
            "bump-013",
            "bump-014",
            "bump-015",
            "bump-016",
            "bump-017",
            "bump-018",
            "bump-019",
            "bump-020",
            "bump-021",
            "bump-022",
            "bump-034",
            "beef-002",
            "beef-003",
            "beef-004",
            "beef-005",
            "beef-006",
            "beef-007",
            "beef-008",
            "beef-009",
            "beef-010",
            "beef-011",
            "beef-012",
            "beef-013",
            "beef-014",
            "beef-015",
            "beef-016",
            "beef-017",
            "beef-018",
            "beef-019",
            "beef-020",
            "beef-021",
            "beef-022",
            "beef-026",
            "atomic-beef-002",
            "atomic-beef-003",
            "atomic-beef-004",
            "atomic-beef-005",
            "atomic-beef-006",
            "atomic-beef-007",
            "atomic-beef-008",
            "atomic-beef-009",
            "atomic-beef-010",
            "atomic-beef-011",
            "atomic-beef-012",
            "atomic-beef-013",
            "atomic-beef-014",
            "atomic-beef-015",
            "atomic-beef-016",
            "atomic-beef-017",
            "atomic-beef-018",
            "atomic-beef-019",
            "atomic-beef-020",
            "atomic-beef-021",
            "atomic-beef-022",
        ],
    ),
    (
        Difference::AncestryAlone,
        "an invalid Atomic BEEF is not written back whole: the writer keeps the subject's ancestry",
        &["atomic-beef-024", "atomic-beef-026"],
    ),
    (
        Difference::Unwritten,
        "an Atomic BEEF whose subject is missing is not written: the atomic writer refuses it",
        &["atomic-beef-025"],
    ),
    (
        Difference::Place,
        "the block has one transaction, so its place is 0; the proof file writes 1",
        &["tsc-001"],
    ),
];

// ============================================================================
// The checkout, at the pin
// ============================================================================

/// The commit of `tests/sibling/PIN`: 40 lower-case hex digits and a newline.
fn pinned_commit() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/sibling/PIN");
    let text = std::fs::read_to_string(path).expect("tests/sibling/PIN");
    let pin = text.strip_suffix('\n').expect("one line");
    let digit = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    assert!(pin.len() == 40 && pin.bytes().all(digit), "PIN: {pin:?}");
    pin.to_owned()
}

/// One git command in the checkout, its output trimmed, or the reason there is none.
fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

/// Why `dir` is not a checkout of the specification at `pin` with the files read here as that
/// commit holds them, or `None` when it is.
fn checkout_refusal(dir: &Path, pin: &str) -> Option<String> {
    let commit = match git(dir, &["rev-parse", "HEAD"]) {
        Ok(commit) => commit,
        Err(why) => return Some(format!("{} is no git checkout: {why}", dir.display())),
    };
    if commit != pin {
        return Some(format!(
            "{} is at {commit}; tests/sibling/PIN names {pin}",
            dir.display()
        ));
    }
    let mut args = vec!["status", "--porcelain", "--untracked-files=no", "--"];
    args.extend(files());
    match git(dir, &args) {
        Ok(changed) if changed.is_empty() => None,
        Ok(changed) => Some(format!("{} is changed in place: {changed}", dir.display())),
        Err(why) => Some(format!("{}: {why}", dir.display())),
    }
}

/// Every file read here, once.
fn files() -> BTreeSet<&'static str> {
    let tables = JUDGED.iter().chain(WAITING);
    tables.map(|row| row.0).chain([COLUMN]).collect()
}

/// The checkout `BSV_SPEC_DIR` names, refused unless it stands at the pin; `None` (SKIP) when
/// the variable is unset.
fn spec_dir() -> Option<PathBuf> {
    let Some(dir) = std::env::var_os("BSV_SPEC_DIR") else {
        eprintln!(
            "SKIP: BSV_SPEC_DIR is unset (a checkout of the specification at tests/sibling/PIN): \
             its wire, merkle and chain corpora were not read"
        );
        return None;
    };
    let dir = PathBuf::from(dir);
    if let Some(why) = checkout_refusal(&dir, &pinned_commit()) {
        panic!("BSV_SPEC_DIR: {why}");
    }
    Some(dir)
}

/// The texts of the files read, by path; a missing one is a fault of the run.
type Corpus = BTreeMap<&'static str, String>;

fn load(dir: &Path) -> Result<Corpus, String> {
    let read = |file: &'static str| match std::fs::read_to_string(dir.join(file)) {
        Ok(text) => Ok((file, text)),
        Err(e) => Err(format!("{file}: {e}")),
    };
    files().into_iter().map(read).collect()
}

// ============================================================================
// The run
// ============================================================================

/// What a run found: the rows by file and kind, the wire differences by row, the `nBits`
/// answers, and every fault.
#[derive(Default)]
struct Run {
    judged: Counts,
    waiting: Counts,
    differences: BTreeSet<(Difference, String)>,
    next_bits_answered: usize,
    next_bits_missing: usize,
    in_context: InContext,
    /// The rows whose unspent set was held to `is_unspendable_output`, judged or waiting.
    utxo_sets: usize,
    /// The rows of `ef.jsonl` the entry read as extended, as plain, and refused.
    entry_reads: [usize; 3],
    /// The `apply` rows the entry decided, and those it answered as a coin from before Genesis.
    entry_rows: [usize; 2],
    faults: Vec<String>,
}

impl Run {
    /// Counts one judged row and keeps its fault, if any.
    fn judge(&mut self, file: &'static str, kind: &str, id: &str, verdict: Result<(), String>) {
        *self.judged.entry((file, kind.to_owned())).or_default() += 1;
        if let Err(why) = verdict {
            self.faults.push(format!("{file} {id}: {why}"));
        }
    }

    /// Judges the rows of one file of the corpus; a file no arm names is a fault.
    fn file(&mut self, corpus: &Corpus, file: &'static str) {
        let Some(text) = corpus.get(file) else {
            self.faults.push(format!("{file}: missing"));
            return;
        };
        let rows: Vec<Value> = text.lines().map(json).collect();
        match file {
            EF | BUMP | BEEF | ATOMIC | TSC => self.wire(file, &rows, corpus),
            SUBTREE => {
                for row in &rows {
                    self.judge(file, "", str_of(row, "id"), subtree(row));
                }
            }
            PATHS | BLOCKS => {
                for row in &rows {
                    let place = |()| if file == PATHS { place(row) } else { Ok(()) };
                    let verdict = whole_block(row).and_then(place);
                    self.judge(file, "", str_of(row, "block_hash"), verdict);
                }
            }
            HEADERS => self.headers(&rows),
            BLOCK | FINALITY | UTXO | ERAS => {
                for (row, line) in rows.iter().zip(text.lines()) {
                    self.kinds(file, row, line);
                }
            }
            _ => self.faults.push(format!("{file}: read by nothing")),
        }
    }

    /// A row of a chain file: judged when a function answers it, counted as waiting when not.
    fn kinds(&mut self, file: &'static str, row: &Value, line: &str) {
        let kind = str_of(row, if file == ERAS { "case" } else { "kind" });
        let verdict = match (file, kind) {
            (BLOCK, "pow") => pow(row),
            (BLOCK, "compact") => compact(row, line),
            (BLOCK, "nextwork") => next_work(row),
            (BLOCK, "context-header") => context_header(row),
            (BLOCK, "subsidy") => subsidy(row),
            (BLOCK | FINALITY, "block") if not_asked_block(row) => {
                *self.waiting.entry((file, kind.to_owned())).or_default() += 1;
                return;
            }
            (BLOCK, "block") => block_alone(row),
            (BLOCK, "context-block") => context_block(row),
            (BLOCK, "coinbase-amount") => coinbase_amount(row),
            (FINALITY, "block") => finality_in_block(row),
            (ERAS, "lock-cutoff") => lock_cutoff(row),
            (ERAS, "era") => era(row),
            (FINALITY, "median") if has_median(row) => median(row),
            (FINALITY, "finality") => finality(row),
            (FINALITY, "tip") => tip(row),
            (UTXO, _) => {
                // the entry's answer is held to the row beside the row's own verdict
                if let Err(why) = entry(row, &mut self.entry_rows) {
                    let id = str_of(row, "id");
                    self.faults.push(format!("{file} {id}: {why}"));
                }
                match utxo(row, &mut self.utxo_sets) {
                    Ok(Utxo::Judged) => Ok(()),
                    Err(why) => Err(why),
                    Ok(Utxo::NotAsked) => {
                        *self.waiting.entry((file, kind.to_owned())).or_default() += 1;
                        return;
                    }
                }
            }
            (ERAS, "regtest-bits") => regtest_bits(row),
            (ERAS, "version") => version(row),
            _ => {
                *self.waiting.entry((file, kind.to_owned())).or_default() += 1;
                return;
            }
        };
        self.judge(file, kind, str_of(row, "id"), verdict);
    }

    fn wire(&mut self, file: &'static str, rows: &[Value], corpus: &Corpus) {
        let column: BTreeMap<String, Value> = corpus
            .get(COLUMN)
            .map(|text| text.lines().map(json))
            .into_iter()
            .flatten()
            .map(|answer| (str_of(&answer, "id").to_owned(), answer))
            .collect();
        for row in rows {
            let id = str_of(row, "id");
            let answer = column.get(id).ok_or("no line of the column".to_owned());
            let verdict = answer.and_then(|spec| match file {
                EF => entry_reads(row, spec, &mut self.entry_reads).and_then(|()| ef(row, spec)),
                BUMP => bump(row, spec),
                TSC => tsc(row, spec),
                _ => beef(row, spec),
            });
            let verdict = verdict.map(|difference| {
                self.differences
                    .extend(difference.map(|found| (found, id.to_owned())));
            });
            self.judge(file, "", id, verdict);
        }
    }

    fn headers(&mut self, rows: &[Value]) {
        let chain: Headers = rows
            .iter()
            .map(|row| {
                let header = BlockHeader::from_hex(str_of(row, "header")).unwrap();
                (u32_of(row, "height"), header)
            })
            .collect();
        for row in rows {
            let verdict = header(row, &chain).map(|answered| {
                if answered {
                    self.next_bits_answered += 1;
                } else {
                    self.next_bits_missing += 1;
                }
            });
            let verdict = verdict.and_then(|()| in_context(row, &chain, &mut self.in_context));
            self.judge(HEADERS, "", str_of(row, "id"), verdict);
        }
    }

    /// The faults of the rows, then of the tables: a count that moved, a kind on neither table,
    /// a difference not named and a named one that did not occur.
    fn finish(mut self, judged: &[(&str, &str, usize)], waiting: &[(&str, &str, usize)]) -> Self {
        for (what, table, found) in [
            ("judged", judged, &self.judged),
            ("waiting", waiting, &self.waiting),
        ] {
            let pinned: BTreeMap<(&str, &str), usize> =
                table.iter().map(|&(f, k, n)| ((f, k), n)).collect();
            let found: BTreeMap<(&str, &str), usize> = found
                .iter()
                .map(|((f, k), n)| ((*f, k.as_str()), *n))
                .collect();
            let keys: BTreeSet<_> = pinned.keys().chain(found.keys()).collect();
            for key in keys {
                let (pin, seen) = (pinned.get(key), found.get(key));
                if pin != seen {
                    self.faults.push(format!(
                        "{} {:?}: {seen:?} rows {what}, {pin:?} on the table",
                        key.0, key.1
                    ));
                }
            }
        }
        self
    }

    /// The faults of the differences: one not named, and a named one that did not occur.
    fn finish_wire(mut self, named: &[(Difference, &str, &[&str])]) -> Self {
        let named: BTreeSet<(Difference, String)> = named
            .iter()
            .flat_map(|(what, _, ids)| ids.iter().map(|id| (*what, (*id).to_owned())))
            .collect();
        for (what, id) in self.differences.difference(&named) {
            self.faults
                .push(format!("{id}: {what:?}, a difference not named"));
        }
        for (what, id) in named.difference(&self.differences) {
            self.faults
                .push(format!("{id}: {what:?} is named and no longer occurs"));
        }
        self
    }
}

/// Every row of `only` (or of every file), judged against the tables.
fn run(corpus: &Corpus, only: &[&'static str]) -> Run {
    let mut run = Run::default();
    for &file in only {
        run.file(corpus, file);
    }
    let of = |table: &'static [(&'static str, &'static str, usize)]| -> Vec<_> {
        table
            .iter()
            .filter(|r| only.contains(&r.0))
            .copied()
            .collect()
    };
    let run = run.finish(&of(JUDGED), &of(WAITING));
    if only.contains(&BUMP) {
        run.finish_wire(NAMED)
    } else {
        run
    }
}

// ============================================================================
// Reading a row
// ============================================================================

fn json(line: &str) -> Value {
    serde_json::from_str(line).expect("a JSON row")
}

fn str_of<'a>(row: &'a Value, key: &str) -> &'a str {
    row[key].as_str().unwrap_or_else(|| panic!("no text {key}"))
}

fn u32_of(row: &Value, key: &str) -> u32 {
    let n = row[key]
        .as_u64()
        .unwrap_or_else(|| panic!("no number {key}"));
    u32::try_from(n).unwrap()
}

fn list<'a>(row: &'a Value, key: &str) -> &'a [Value] {
    row[key]
        .as_array()
        .unwrap_or_else(|| panic!("no list {key}"))
}

/// A hash's display text as its 32 wire bytes.
fn display(text: &str) -> Hash32 {
    *Txid::from_hex(text).unwrap().as_wire_bytes()
}

fn same<T: PartialEq + std::fmt::Debug>(what: &str, ours: &T, theirs: &T) -> Result<(), String> {
    if ours == theirs {
        Ok(())
    } else {
        Err(format!("{what}: {ours:?}, the row holds {theirs:?}"))
    }
}

// ============================================================================
// corpus/merkle and corpus/chain
// ============================================================================

/// The txids of a row in wire order, `read` from their texts.
fn leaves(row: &Value, key: &str, read: fn(&str) -> Hash32) -> Vec<Hash32> {
    let ids = list(row, key).iter();
    ids.map(|id| read(id.as_str().unwrap())).collect()
}

/// The root and flag of the leaves given one at a time.
fn built(leaves: &[Hash32]) -> MerkleRoot {
    let mut builder = MerkleRootBuilder::new();
    leaves.iter().for_each(|leaf| builder.push(*leaf));
    builder.root()
}

/// The one row of `subtree-vectors.jsonl` whose subtrees are not those of a list cut at one power
/// of two: subtrees of 3 leaves and 2.
const UNEVEN: &str = "leading-subtree-three";

/// The root of the row's list through its subtrees, or the refusal of [`UNEVEN`]'s.
fn of_subtrees(row: &Value, leaves: &[Hash32], whole: MerkleRoot) -> Result<(), String> {
    let mut rest = leaves;
    let mut subtrees = Vec::new();
    for length in list(row, "subtree_lengths") {
        let length = length.as_u64().unwrap();
        let (subtree, after) = rest.split_at(usize::try_from(length).unwrap());
        subtrees.push((merkle_root(subtree), length));
        rest = after;
    }
    same("the leaves in no subtree", &rest.len(), &0)?;
    let expected = if str_of(row, "id") == UNEVEN {
        Err(SubtreeError::NotPowerOfTwo { leaves: 3 })
    } else {
        Ok(whole)
    };
    same(
        "the root of the subtrees",
        &merkle_root_of_subtrees(&subtrees),
        &expected,
    )
}

/// The hashes of `subtree-vectors.jsonl` are texts of their wire bytes, never reversed.
fn subtree(row: &Value) -> Result<(), String> {
    let plain = |text: &str| from_hex(text).unwrap().try_into().unwrap();
    let txids = leaves(row, "txids", plain);
    let ours = merkle_root(&txids);
    let root = to_hex(&ours.root);
    same("the root", &root.as_str(), &str_of(row, "reference_root"))?;
    if let Some(header) = row["header_root"].as_str() {
        same("the header's root", &root.as_str(), &header)?;
    }
    let mutated = row["reference_mutated"].as_bool().unwrap();
    same("the mutation flag", &ours.mutated, &mutated)?;
    same("the root built", &built(&txids), &ours)?;
    of_subtrees(row, &txids, ours)
}

fn whole_block(row: &Value) -> Result<(), String> {
    let txids = leaves(row, "block_txids", display);
    let ours = merkle_root(&txids);
    let header = BlockHeader::from_hex(str_of(row, "header_hex")).map_err(|e| e.to_string())?;
    same(
        "the header's id",
        &header.id().as_str(),
        &str_of(row, "block_hash"),
    )?;
    same("the root", &ours.root, &header.merkle_root)?;
    same(
        "the root's text",
        &ours.root,
        &display(str_of(row, "merkle_root")),
    )?;
    same("the mutation flag", &ours.mutated, &false)?;
    same("the root built", &built(&txids), &ours)
}

/// The place `MerklePath::position_of` answers for a row's transaction, from the path its
/// block's list builds, before and after a write and a read: the row's `index`, against the
/// row's `merkle_root`.
fn place(row: &Value) -> Result<(), String> {
    let txids = leaves(row, "block_txids", display);
    let index = row["index"].as_u64().ok_or("no index")?;
    let path = MerklePath::from_leaves(u32_of(row, "height"), &txids, &[index]);
    let path = path.map_err(|e| e.to_string())?;
    let txid = Txid::from_hex(str_of(row, "txid")).map_err(|e| e.to_string())?;
    let root = MerkleHash::from_wire_bytes(display(str_of(row, "merkle_root")));
    let bytes = path.to_binary().map_err(|e| e.to_string())?;
    let read = MerklePath::from_binary(&bytes).map_err(|e| e.to_string())?;
    for path in [path, read] {
        let ours = path.position_of(txid, root).map_err(|e| e.to_string())?;
        same("the position", &ours, &index)?;
    }
    Ok(())
}

/// The headers the file holds, by height: three runs of mainnet and the genesis.
struct Headers(BTreeMap<u32, BlockHeader>);

impl FromIterator<(u32, BlockHeader)> for Headers {
    fn from_iter<I: IntoIterator<Item = (u32, BlockHeader)>>(rows: I) -> Self {
        Self(rows.into_iter().collect())
    }
}

impl HeaderAncestry for Headers {
    fn link_at(&self, height: u32) -> Option<HeaderLink> {
        let &BlockHeader { time, bits, .. } = self.0.get(&height)?;
        Some(HeaderLink { height, time, bits })
    }
}

/// One mainnet header: its id, its proof of work and its `nBits`. `false` when the rule needs an
/// ancestor the file does not hold.
fn header(row: &Value, chain: &Headers) -> Result<bool, String> {
    let main = ChainParams::main();
    let height = u32_of(row, "height");
    let header = BlockHeader::from_hex(str_of(row, "header")).map_err(|e| e.to_string())?;
    same(
        "the bytes",
        &header.to_hex().as_str(),
        &str_of(row, "header"),
    )?;
    same("the id", &header.id().as_str(), &str_of(row, "hash"))?;
    let expected = &row["expected"];
    let proof = header.check_proof_of_work(&main.pow_limit).is_ok();
    same(
        "the proof of work",
        &proof,
        &expected["proofOfWork"].as_bool().unwrap(),
    )?;
    let bits = u32_of(expected, "nextBits");
    let Some(parent) = height.checked_sub(1) else {
        // the genesis has no parent (`src/pow.cpp:101-104`)
        return same("nBits", &main.pow_limit_bits(), &bits).map(|()| true);
    };
    if let Some(held) = chain.0.get(&parent) {
        same("the parent", &header.prev_hash, &held.hash())?;
    }
    match next_work_required(&main, chain, parent, header.time) {
        Ok(ours) => same("nBits", &ours, &bits).map(|()| true),
        Err(DifficultyError::MissingAncestor { height }) if chain.0.contains_key(&height) => {
            Err(format!("the header at {height} is held and was not read"))
        }
        Err(DifficultyError::MissingAncestor { .. }) => Ok(false),
        Err(other) => Err(other.to_string()),
    }
}

/// A chain whose every header carries the same bits, under parameters that never retarget: the
/// next work is those bits (`src/pow.cpp:106-109`), so the rules after it are asked alone.
struct SameBits<'a>(&'a Headers, u32);

impl HeaderAncestry for SameBits<'_> {
    fn link_at(&self, height: u32) -> Option<HeaderLink> {
        let link = self.0.link_at(height)?;
        Some(HeaderLink {
            bits: self.1,
            ..link
        })
    }
}

/// A version judged alone at a height over 0: by [`check_header_in_context`] on eleven headers one
/// second older, with their bits.
fn version_at(params: ChainParams, height: u32, version: i32) -> Result<(), HeaderContextRefusal> {
    let parent = height.checked_sub(1).unwrap();
    let (time, bits) = (1, params.pow_limit_bits());
    let chain: Vec<HeaderLink> = (parent.saturating_sub(10)..=parent)
        .map(|height| HeaderLink {
            height,
            time: 0,
            bits,
        })
        .collect();
    let mut header = BlockHeader::from_binary(&[0; 80]).unwrap();
    (header.version, header.time, header.bits) = (version, time, bits);
    let params = params.with_no_retargeting(true);
    check_header_in_context(&header, &params, &chain[..], parent, 0)
}

/// One mainnet header after its parent, by the whole function, then by its time rules and by its
/// version rule alone. The clock is the header's own time: the caller's at that hour is not known.
fn in_context(row: &Value, chain: &Headers, counts: &mut InContext) -> Result<(), String> {
    let main = ChainParams::main();
    let height = u32_of(row, "height");
    let header = BlockHeader::from_hex(str_of(row, "header")).map_err(|e| e.to_string())?;
    // the genesis at 1, the lowest height there is an answer for: a floor holds from its height
    // up, so a version taken at 1 is taken at 0
    version_at(main.clone(), height.max(1), header.version)
        .map_err(|e| format!("the version alone: {e}"))?;
    counts.version_alone += 1;
    let Some(parent) = height.checked_sub(1) else {
        return Ok(());
    };
    let missing = |height: u32| match chain.0.contains_key(&height) {
        true => Err(format!("the header at {height} is held and was not read")),
        false => Ok(()),
    };
    let clock = i64::from(header.time);
    match check_header_in_context(&header, &main, chain, parent, clock) {
        Ok(()) => counts.passed += 1,
        Err(HeaderContextRefusal::MissingAncestor { height }) => {
            missing(height)?;
            counts.missing_ancestor += 1;
        }
        Err(refusal) => return Err(refusal.to_string()),
    }
    let flat = main.with_no_retargeting(true);
    match check_header_in_context(&header, &flat, &SameBits(chain, header.bits), parent, clock) {
        Ok(()) => counts.time_alone += 1,
        Err(HeaderContextRefusal::MissingAncestor { height }) => missing(height)?,
        Err(refusal) => return Err(format!("the time alone: {refusal}")),
    }
    Ok(())
}

/// The parameters of the network a row names: regtest's where it names none.
fn network(row: &Value) -> ChainParams {
    match row["network"].as_str() {
        Some("mainnet") => ChainParams::main(),
        Some("testnet") => ChainParams::test(),
        Some("regtest") | None => ChainParams::regtest(),
        Some(other) => panic!("network {other}"),
    }
}

/// The parameters a row of `block.jsonl` is judged under: its network's, with the heights it sets.
fn params(row: &Value) -> ChainParams {
    let mut params = network(row);
    for (name, height) in row["params"].as_object().into_iter().flatten() {
        let height = u32::try_from(height.as_u64().unwrap()).unwrap();
        params = match name.as_str() {
            "daaHeight" => params.with_daa_height(height),
            "csvHeight" => params.with_csv_height(height),
            "bip34Height" => params.with_bip34_height(height),
            "bip65Height" => params.with_bip65_height(height),
            "bip66Height" => params.with_bip66_height(height),
            other => panic!("parameter {other}"),
        };
    }
    params
}

fn pow(row: &Value) -> Result<(), String> {
    let hash = U256::from_u64(row["hash"].as_u64().unwrap()).to_le_bytes();
    let verdict = check_proof_of_work(&hash, u32_of(row, "bits"), &params(row).pow_limit);
    same(
        "the proof of work",
        &verdict.is_ok(),
        &row["expected"].as_bool().unwrap(),
    )
}

/// The target is a 256-bit decimal, which a JSON number of the test's reader would round: its
/// digits are read from the row's own text.
fn compact(row: &Value, line: &str) -> Result<(), String> {
    let field = |text: &str, key: &str| -> Box<RawValue> {
        let mut fields: BTreeMap<String, Box<RawValue>> = serde_json::from_str(text).unwrap();
        fields.remove(key).unwrap()
    };
    let digits = field(field(line, "expected").get(), "target");
    let target = digits.get().bytes().fold(U256::ZERO, |sum, digit| {
        assert!(digit.is_ascii_digit(), "the target {digits}");
        let digit = U256::from_u64(u64::from(digit - b'0'));
        sum.wrapping_mul_u64(10).wrapping_add(digit)
    });
    let ours = CompactTarget::from_bits(u32_of(row, "bits"));
    let expected = &row["expected"];
    same("the target", &ours.target, &target)?;
    same(
        "the sign",
        &ours.negative,
        &expected["negative"].as_bool().unwrap(),
    )?;
    same(
        "the overflow",
        &ours.overflow,
        &expected["overflow"].as_bool().unwrap(),
    )
}

/// The headers of a row's `previous`, by ascending height: its `ancestors` run from the parent, at
/// its `height`, down.
fn ancestors(previous: &Value) -> Vec<HeaderLink> {
    let mut chain: Vec<HeaderLink> = (0..=u32_of(previous, "height"))
        .rev()
        .zip(list(previous, "ancestors"))
        .map(|(height, link)| HeaderLink {
            height,
            time: u32_of(link, "time"),
            bits: u32_of(link, "bits"),
        })
        .collect();
    chain.reverse();
    chain
}

/// The next work after `previous`. A row with no expected value holds too few ancestors.
fn next_work(row: &Value) -> Result<(), String> {
    let params = params(row);
    let header = BlockHeader::from_hex(str_of(row, "header")).map_err(|e| e.to_string())?;
    let expected = row["expected"].as_u64();
    let previous = &row["previous"];
    if previous.is_null() {
        let ours = u64::from(params.pow_limit_bits());
        return same("the next work", &Some(ours), &expected);
    }
    let parent = u32_of(previous, "height");
    let chain = ancestors(previous);
    match (
        next_work_required(&params, &chain[..], parent, header.time),
        expected,
    ) {
        (Ok(ours), Some(bits)) => same("the next work", &u64::from(ours), &bits),
        (Err(DifficultyError::MissingAncestor { .. }), None) => Ok(()),
        (ours, expected) => Err(format!("{ours:?}, the row holds {expected:?}")),
    }
}

/// The status and the reason of a row's `expected`, against the answer for its header. The row's
/// `code` is the peer protocol's number for the reason, which this crate does not answer.
fn same_verdict(ours: Result<(), HeaderContextRefusal>, expected: &Value) -> Result<(), String> {
    let (status, reason) = match ours {
        Ok(()) => ("ok", None),
        Err(HeaderContextRefusal::MissingAncestor { .. }) => ("unresolved", None),
        Err(refusal) => ("rejected", Some(refusal.to_string())),
    };
    same("the status", &status, &str_of(expected, "status"))?;
    same(
        "the reason",
        &reason.as_deref(),
        &expected["reason"].as_str(),
    )
}

/// A header after `previous`, by the row's clock.
fn context_header(row: &Value) -> Result<(), String> {
    let header = BlockHeader::from_hex(str_of(row, "header")).map_err(|e| e.to_string())?;
    let previous = &row["previous"];
    let ours = check_header_in_context(
        &header,
        &params(row),
        &ancestors(previous)[..],
        u32_of(previous, "height"),
        row["now"].as_i64().ok_or("no clock")?,
    );
    same_verdict(ours, &row["expected"])
}

/// A header's version at a height of its network, by [`version_at`].
fn version(row: &Value) -> Result<(), String> {
    let version = i32::try_from(row["version"].as_i64().unwrap()).unwrap();
    let ours = version_at(network(row), u32_of(row, "height"), version);
    same_verdict(ours, &row["expected"])
}

fn subsidy(row: &Value) -> Result<(), String> {
    let ours = block_subsidy(u32_of(row, "height"), &network(row));
    same("the subsidy", &Some(ours), &row["expected"].as_u64())
}

/// Whether [`BLOCKS_NOT_ASKED`] holds the row.
fn not_asked_block(row: &Value) -> bool {
    let mut ids = BLOCKS_NOT_ASKED.iter().flat_map(|(_, ids)| *ids);
    ids.any(|id| *id == row["id"])
}

/// A block's header and transactions, whatever their amounts, from its bytes.
fn whole(row: &Value) -> (BlockHeader, Vec<Transaction>) {
    let bytes = from_hex(str_of(row, "block")).unwrap();
    let header = BlockHeader::from_binary(&bytes[..80]).unwrap();
    // every count of the corpus's blocks is one byte
    let (count, mut rest) = (bytes[80], &bytes[81..]);
    assert!(count < 0xfd);
    let txs = (0..count).map(|_| {
        let (tx, after) = rest.split_at(tx_length(rest));
        rest = after;
        parsed_tx(tx)
    });
    let txs = txs.collect();
    assert!(rest.is_empty(), "bytes after the block");
    (header, txs)
}

/// The length of the transaction at the front of `bytes`.
fn tx_length(bytes: &[u8]) -> usize {
    let mut reader = Reader::new(bytes);
    reader.read_bytes(4).unwrap();
    for _ in 0..reader.read_var_int_num().unwrap() {
        reader.read_bytes(36).unwrap();
        reader.read_var_bytes().unwrap();
        reader.read_bytes(4).unwrap();
    }
    for _ in 0..reader.read_var_int_num().unwrap() {
        reader.read_bytes(8).unwrap();
        reader.read_var_bytes().unwrap();
    }
    reader.read_bytes(4).unwrap();
    reader.position()
}

/// The status, the reason and whether the copy may be damaged, of a row's `expected`.
fn same_block_verdict(ours: Result<(), BlockRefusal>, expected: &Value) -> Result<(), String> {
    let (status, reason, corruption) = match ours {
        Ok(()) => ("ok", None, None),
        Err(refusal) => (
            "rejected",
            refusal.reject_reason(),
            Some(refusal.corruption_possible()),
        ),
    };
    same("the status", &status, &str_of(expected, "status"))?;
    same("the reason", &reason, &expected["reason"].as_str())?;
    let theirs = expected["corruptionPossible"].as_bool();
    same("a damaged copy", &corruption, &theirs)
}

/// The block-size limit of a row, `None` where it turns the check off or sets none.
fn size_limit(row: &Value) -> Option<u64> {
    let limit = row["config"]["excessiveBlockSize"].as_u64();
    limit.filter(|_| row["options"]["maxBlockSize"] != false)
}

/// A block by itself: its proof of work first where the row asks it, as a caller does. The three
/// rows that lower the limit on signature operations and pass, or are refused for another rule,
/// have that answer under the node's own limit.
fn block_alone(row: &Value) -> Result<(), String> {
    let (header, txs) = whole(row);
    let params = params(row);
    if row["options"]["proofOfWork"] != false {
        if let Err(refusal) = header.check_proof_of_work(&params.pow_limit) {
            // `src/validation.cpp:5741-5743`
            let expected = &row["expected"];
            return same(
                "the reason",
                &expected["reason"].as_str(),
                &Some("high-hash"),
            )
            .map_err(|why| format!("{why}: {refusal}"));
        }
    }
    let ours = check_block(
        &header,
        &txs,
        u32_of(row, "height"),
        &params,
        size_limit(row),
    );
    same_block_verdict(ours, &row["expected"])
}

/// A block after its parent. The size, which the node asks a second time here, is
/// `check_block`'s, under the row's limit.
fn context_block(row: &Value) -> Result<(), String> {
    let (header, txs) = whole(row);
    let (params, previous) = (params(row), &row["previous"]);
    let parent = u32_of(previous, "height");
    let ours = match check_block(&header, &txs, parent + 1, &params, size_limit(row)) {
        Err(refusal @ BlockRefusal::Oversize { .. }) => Err(refusal),
        // the row asks nothing of what a block is by itself
        _ => check_block_in_context(&header, &txs, &params, &ancestors(previous)[..], parent),
    };
    same_block_verdict(ours, &row["expected"])
}

fn coinbase_amount(row: &Value) -> Result<(), String> {
    let coinbase = parsed_tx(&from_hex(str_of(row, "tx")).unwrap());
    let fees = row["fees"].as_u64().unwrap();
    let ours = check_coinbase_value(&coinbase, u32_of(row, "height"), fees, &network(row));
    same_block_verdict(ours, &row["expected"])
}

/// The answer for a block of `tx` alone at `height`, of the time `time`, after a parent whose
/// `times` run from it down. Where a row lists the parent's alone, every header has it, which
/// leaves the median what it is.
fn locked_at(
    tx: &Transaction,
    height: u32,
    time: u32,
    times: &[Value],
    params: &ChainParams,
) -> Result<(), BlockRefusal> {
    let read = height.min(MEDIAN_SPAN) as usize;
    let times: Vec<u32> = times
        .iter()
        .map(|time| time.as_u64().unwrap().try_into().unwrap())
        .collect();
    let times = if times.len() == 1 {
        vec![times[0]; read]
    } else {
        times
    };
    assert_eq!(times.len(), read, "the times the median reads");
    let mut chain: Vec<HeaderLink> = (0..height)
        .rev()
        .zip(times)
        .map(|(height, time)| HeaderLink {
            height,
            time,
            bits: 0,
        })
        .collect();
    chain.reverse();
    // the transaction is no coinbase, so none begins with the height
    let params = params.clone().with_bip34_height(u32::MAX);
    let mut header = BlockHeader::from_binary(&[0; 80]).unwrap();
    header.time = time;
    check_block_in_context(
        &header,
        std::slice::from_ref(tx),
        &params,
        &chain[..],
        height - 1,
    )
}

/// A lock time in a block. The genesis has no parent, so no context: its transactions are asked
/// by `is_final`, at the height 0 against a median of 0 (`src/validation.cpp:6042,6055-6056`).
fn finality_in_block(row: &Value) -> Result<(), String> {
    let height = u32_of(row, "height");
    let params = ChainParams::regtest().with_csv_height(u32_of(row, "csvHeight"));
    let ours = if height == 0 {
        assert!(list(row, "times").is_empty());
        is_final(&locked(row), 0, 0)
            .then_some(())
            .ok_or(BlockRefusal::NotFinal { index: 0 })
    } else {
        locked_at(
            &locked(row),
            height,
            u32_of(row, "blockTime"),
            list(row, "times"),
            &params,
        )
    };
    let expected = &row["expected"];
    let status = if ours.is_ok() { "final" } else { "rejected" };
    same("the status", &status, &str_of(expected, "status"))?;
    let reason = ours.err().and_then(|refusal| refusal.reject_reason());
    same("the reason", &reason, &expected["reason"].as_str())
}

/// A lock time on either side of the height CSV is active at, and the cutoff itself: the lowest
/// time that is not final.
fn lock_cutoff(row: &Value) -> Result<(), String> {
    let (height, time) = (u32_of(row, "height"), u32_of(row, "blockTime"));
    let ours = |lock_time| {
        let mut input = TransactionInput::new(Txid::from_wire_bytes([1; 32]), 0);
        input.sequence = u32_of(row, "sequence");
        let tx = Transaction::with_params(2, vec![input], Vec::new(), lock_time);
        locked_at(&tx, height, time, list(row, "previousTimes"), &network(row))
    };
    let expected = &row["expected"];
    let answer = ours(u32_of(row, "lockTime"));
    let status = if answer.is_ok() { "ok" } else { "rejected" };
    same("the status", &status, &str_of(expected, "status"))?;
    let reason = answer.err().and_then(|refusal| refusal.reject_reason());
    same("the reason", &reason, &expected["reason"].as_str())?;
    let cutoff = u32_of(expected, "cutoff");
    same("below the cutoff", &ours(cutoff - 1), &Ok(()))?;
    let refused = Err(BlockRefusal::NotFinal { index: 0 });
    same("at the cutoff", &ours(cutoff), &refused)
}

/// The era at a height of mainnet, and whether a block's signature operations are counted there:
/// one of 20,001 of them is refused where they are.
fn era(row: &Value) -> Result<(), String> {
    let (height, expected) = (u32_of(row, "height"), &row["expected"]);
    same("the network", &str_of(row, "network"), &"mainnet")?;
    let era = match ProtocolEra::mainnet(height) {
        None => "preGenesis",
        Some(era) if era.is_chronicle() => "chronicle",
        Some(_) => "genesis",
    };
    same("the era", &era, &str_of(expected, "era"))?;
    let tx = |txid: [u8; 32], index, signatures: usize| {
        let mut input = TransactionInput::new(Txid::from_wire_bytes(txid), index);
        input.set_unlocking_script(UnlockingScript::from_binary(&[0x51, 0x51]).unwrap());
        let script = LockingScript::from_binary(&vec![0xac; signatures]).unwrap();
        Transaction::with_params(1, vec![input], vec![TransactionOutput::new(1, script)], 0)
    };
    let txs = [tx([0; 32], u32::MAX, 1), tx([1; 32], 0, 20_000)];
    let mut header = BlockHeader::from_binary(&[0; 80]).unwrap();
    header.merkle_root = block_merkle_root(&txs).root;
    let ours = check_block(&header, &txs, height, &ChainParams::main(), None);
    let (index, count, limit) = (1, 20_001, 20_000);
    let refused = Err(BlockRefusal::TooManySigOps {
        index,
        count,
        limit,
    });
    let counted = expected["blockSigOpsCounted"].as_bool().unwrap();
    same("counted", &ours, if counted { &refused } else { &Ok(()) })
}

/// The headers `median_time_past` reads (`nMedianTimeSpan`, `src/block_index.h:720`).
const MEDIAN_SPAN: u32 = 11;

/// Whether `median_time_past` takes the row's question: its own span, over one header or more.
fn has_median(row: &Value) -> bool {
    u32_of(row, "span") == MEDIAN_SPAN && !list(row, "times").is_empty()
}

fn median(row: &Value) -> Result<(), String> {
    let ours = times_median(row)?;
    same("the median", &Some(ours), &row["expected"].as_i64())
}

/// The median time past of the newest header, whose `times` run from it down to the genesis.
fn times_median(row: &Value) -> Result<i64, String> {
    let times = list(row, "times").iter().rev();
    let chain: Vec<HeaderLink> = (0..)
        .zip(times)
        .map(|(height, time)| HeaderLink {
            height,
            time: u32::try_from(time.as_u64().unwrap()).unwrap(),
            bits: 0,
        })
        .collect();
    let tip = chain.last().ok_or("no header")?.height;
    median_time_past(&chain[..], tip).map_err(|e| e.to_string())
}

/// The next work of regtest's first blocks, each from the bits answered for the one before it and
/// the first from the genesis bits.
fn regtest_bits(row: &Value) -> Result<(), String> {
    same("the network", &str_of(row, "network"), &"regtest")?;
    let params = ChainParams::regtest();
    let link = |height, bits| HeaderLink {
        height,
        time: 0,
        bits,
    };
    let mut chain = vec![link(0, params.pow_limit_bits())];
    for parent in 0..u32_of(row, "blocks") {
        let bits = next_work_required(&params, &chain[..], parent, 0).map_err(|e| e.to_string())?;
        chain.push(link(parent + 1, bits));
    }
    let ours: Vec<Value> = chain[1..]
        .iter()
        .map(|block| format!("{:08x}", block.bits).into())
        .collect();
    same(
        "the bits",
        &ours.as_slice(),
        &list(&row["expected"], "bits"),
    )
}

/// The transaction of a finality row: its lock time and its sequences.
fn locked(row: &Value) -> Transaction {
    let sequences = list(row, "sequences").iter();
    let inputs = sequences.map(|sequence| {
        let mut input = TransactionInput::new(Txid::from_wire_bytes([1; 32]), 0);
        input.sequence = u32::try_from(sequence.as_u64().unwrap()).unwrap();
        input
    });
    Transaction::with_params(
        u32_of(row, "version"),
        inputs.collect(),
        Vec::new(),
        u32_of(row, "lockTime"),
    )
}

fn finality(row: &Value) -> Result<(), String> {
    let time = row["time"].as_i64().unwrap();
    let ours = is_final(&locked(row), u32_of(row, "height"), time);
    same("final", &Some(ours), &row["expected"].as_bool())
}

/// Whether a transaction is final after the tip (`src/validation.cpp:5977-6037`): at the next
/// height, held to the median time past where the flags ask for it (`LOCKTIME_MEDIAN_TIME_PAST`,
/// a negative word being none) and to the present elsewhere. One that is not is refused before
/// Genesis and held from it on.
fn tip(row: &Value) -> Result<(), String> {
    let height = u32_of(row, "tipHeight") + 1;
    let flags = row["flags"].as_i64().unwrap();
    let cutoff = if flags > 0 && flags & 2 != 0 {
        // the caller after the tip takes the median as an `int` (`:5998-6004`)
        i64::from(times_median(row)? as i32)
    } else {
        row["now"].as_i64().unwrap()
    };
    let expected = &row["expected"];
    let ours = if is_final(&locked(row), height, cutoff) {
        "final"
    } else if height >= u32_of(row, "genesisHeight") {
        "heldNonFinal"
    } else {
        same(
            "the reason",
            &Some("bad-txns-nonfinal"),
            &expected["reason"].as_str(),
        )?;
        "rejected"
    };
    same("the status", &ours, &str_of(expected, "status"))
}

/// How far a row of `utxo.jsonl` is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Utxo {
    /// The whole answer.
    Judged,
    /// On the list of [`NOT_ASKED`].
    NotAsked,
}

/// A row of `utxo.jsonl`: the reason of its refusal, or its fee and the unspent set after it.
/// The set is held wherever the row carries one, and counted in `sets`.
fn utxo(row: &Value, sets: &mut usize) -> Result<Utxo, String> {
    let id = str_of(row, "id");
    if row["expected"].get("state").is_some() {
        unspent_after(row)?;
        *sets += 1;
    }
    let not_asked = NOT_ASKED.iter().any(|(_, ids)| ids.contains(&id));
    if not_asked && !id.starts_with("confiscation-tx/") {
        return Ok(Utxo::NotAsked);
    }
    let reason = row["expected"]["reason"].as_str().unwrap_or_default();
    if reason.starts_with(SCRIPT_REASON) {
        // the entry's verdict, held to the row by [`entry`]: `check_inputs` runs no script
        let decided = ENTRY_DECIDES.contains(&id);
        return same("decided by the entry", &decided, &true).map(|()| Utxo::Judged);
    }
    let ours = if row["kind"] == "fee" {
        fee_between(row)
    } else {
        unspent_answer(row)
    };
    if not_asked {
        let not_judged = Err(None);
        return same("not judged", &ours, &not_judged).map(|()| Utxo::NotAsked);
    }
    let expected = &row["expected"];
    if let Some(fee) = expected["fee"].as_u64() {
        return same("the fee", &ours, &Ok(fee)).map(|()| Utxo::Judged);
    }
    let reason = match str_of(expected, "reason") {
        // the stage alone gives no reason, the block that holds it this one
        // (`src/validation.cpp:2558-2560,3326-3331`)
        "" => "bad-txns-inputs-missingorspent",
        reason => reason,
    };
    same("the reason", &ours, &Err(Some(reason))).map(|()| Utxo::Judged)
}

/// A fee, or the node's reason for a refusal, `None` where a check gives no verdict.
type Fee = Result<u64, Option<&'static str>>;

/// A block's checks of the row's transaction by itself, then against the row's coins. A coin of
/// the value -1 is a spent one. A coinbase spends no coin and pays no fee.
fn unspent_answer(row: &Value) -> Fee {
    let tx = parsed_tx(&from_hex(str_of(row, "tx")).unwrap());
    let context = &row["context"];
    let (height, genesis) = (u32_of(context, "height"), u32_of(context, "genesisHeight"));
    let params = ChainParams::regtest().with_genesis_height(genesis);
    if tx.is_coinbase() {
        let checked = check_coinbase_transaction(&tx, height, &params);
        return checked.map(|()| 0).map_err(|e| e.reject_reason());
    }
    check_regular_transaction(&tx, height, &params).map_err(|e| e.reject_reason())?;
    let coins = list(row, "utxo");
    check_inputs(&tx, height, |txid, index| {
        let coin = coins.iter().find(|coin| {
            // the text of its wire bytes, never reversed
            str_of(coin, "hash") == to_hex(txid.as_wire_bytes()) && u32_of(coin, "index") == index
        })?;
        let value = coin["value"].as_i64().unwrap();
        (value != -1).then(|| {
            CoinFacts::new(value.cast_unsigned(), origin_of(coin))
                .with_coinbase(coin["isCoinbase"].as_bool().unwrap())
                .with_confiscation(coin["isConfiscation"].as_bool().unwrap())
        })
    })
    .map_err(|e| e.reject_reason())
}

/// The unspent set after the row's transaction: the row's coins less those it spends, and each
/// output `is_unspendable_output` does not leave out, made at the row's height
/// (`src/coins.cpp:50-65,548-565`). A coin of the transaction's is compared without
/// `isConfiscation`, a fact of the transaction no function here is asked.
fn unspent_after(row: &Value) -> Result<(), String> {
    type Set = BTreeMap<(String, u32), Value>;
    let keyed = |coins: &[Value]| -> Set {
        let key = |coin: &Value| (str_of(coin, "hash").to_owned(), u32_of(coin, "index"));
        coins.iter().map(|coin| (key(coin), coin.clone())).collect()
    };
    let tx = parsed_tx(&from_hex(str_of(row, "tx")).unwrap());
    let context = &row["context"];
    let (height, genesis) = (u32_of(context, "height"), u32_of(context, "genesisHeight"));
    let mut ours = keyed(list(row, "utxo"));
    let coinbase = tx.is_coinbase();
    for input in tx.inputs().iter().filter(|_| !coinbase) {
        let spent = to_hex(input.source_txid.as_ref().unwrap().as_wire_bytes());
        ours.remove(&(spent, input.source_output_index));
    }
    let made_by = to_hex(tx.txid().as_wire_bytes());
    for (index, output) in (0_u32..).zip(tx.outputs()) {
        let script = output.locking_script.to_binary();
        if is_unspendable_output(&script, height, genesis) {
            continue;
        }
        let coin = serde_json::json!({
            "hash": made_by, "height": height, "index": index, "isCoinbase": coinbase,
            "script": to_hex(&script), "value": output.get_satoshis(),
        });
        ours.insert((made_by.clone(), index), coin);
    }
    let mut theirs = keyed(list(&row["expected"], "state"));
    for (_, coin) in theirs.iter_mut().filter(|(key, _)| key.0 == made_by) {
        coin.as_object_mut().unwrap().remove("isConfiscation");
    }
    same("the unspent set", &ours, &theirs)
}

/// The node's reason for a block whose input's scripts fail, before the script's own error
/// (`src/validation.cpp:3690-3715`).
const SCRIPT_REASON: &str = "blk-bad-inputs";

/// What `SpendingTransaction::judge_against_coins` answers for an `apply` row: the row's coins
/// in input order, each with its script, under the block word at the row's heights.
fn entry_answer(row: &Value) -> Result<u64, JudgeRefusal> {
    let bytes = from_hex(str_of(row, "tx")).unwrap();
    let tx = parsed_tx(&bytes);
    let context = &row["context"];
    let mut params = ChainParams::regtest().with_genesis_height(u32_of(context, "genesisHeight"));
    params.chronicle_height = u32_of(context, "chronicleHeight");
    let unspent = list(row, "utxo");
    let coins: Vec<(CoinFacts, Vec<u8>)> = tx
        .inputs()
        .iter()
        .map(|input| {
            let txid = to_hex(&input.get_source_txid_bytes().unwrap());
            let coin = unspent.iter().find(|coin| {
                str_of(coin, "hash") == txid && u32_of(coin, "index") == input.source_output_index
            });
            let coin = coin.expect("a coin for each input");
            let facts = CoinFacts::new(
                coin["value"].as_i64().unwrap().cast_unsigned(),
                origin_of(coin),
            )
            .with_coinbase(coin["isCoinbase"].as_bool().unwrap())
            .with_confiscation(coin["isConfiscation"].as_bool().unwrap());
            (facts, from_hex(str_of(coin, "script")).unwrap())
        })
        .collect();
    let lent: Vec<(CoinFacts, &[u8])> = coins.iter().map(|(c, s)| (*c, s.as_slice())).collect();
    let (prepared, format) = SpendingTransaction::from_plain_or_extended(&bytes).unwrap();
    assert_eq!(format, TxFormat::Plain);
    let context = SpendContext::new(params, u32_of(context, "height"), Word::Block);
    prepared
        .judge_against_coins(&lent, &context)
        .map(|judged| judged.fee)
}

/// A row of `utxo.jsonl` against the entry: one of [`ENTRY_DECIDES`] answers the row's fee or
/// the node's reason; one of [`ENTRY_BEFORE_GENESIS`] is not judged, for its coin's height; any
/// other `apply` row is one [`ENTRY_LEFT_OUT`] names.
fn entry(row: &Value, rows: &mut [usize; 2]) -> Result<(), String> {
    let id = str_of(row, "id");
    if row["kind"] != "apply" {
        return Ok(());
    }
    if ENTRY_DECIDES.contains(&id) {
        rows[0] += 1;
        let expected = &row["expected"];
        let ours = entry_answer(row).map_err(|refusal| match &refusal {
            JudgeRefusal::Coins(coins) => coins.reject_reason().map(str::to_owned),
            JudgeRefusal::Script {
                input: 0,
                refusal: InputRefusal::Invalid(_),
            } => Some(SCRIPT_REASON.to_owned()),
            other => Some(format!("{other:?}")),
        });
        let theirs = match expected["fee"].as_u64() {
            Some(fee) => Ok(fee),
            // the node's reason, without the script's own error after it
            None => Err(str_of(expected, "reason")
                .split(" (")
                .next()
                .map(str::to_owned)),
        };
        return same("the entry's answer", &ours, &theirs);
    }
    if ENTRY_BEFORE_GENESIS.contains(&id) {
        rows[1] += 1;
        let genesis_height = u32_of(&row["context"], "genesisHeight");
        let before = |refusal: &JudgeRefusal| {
            matches!(refusal, JudgeRefusal::Word { cause: NotJudgedCause::PreGenesisCoin { height, genesis_height: genesis }, .. }
                if *height < genesis_height && *genesis == genesis_height)
                && refusal.not_judged()
        };
        let ours = entry_answer(row);
        let waits = ours.as_ref().is_err_and(before);
        return same(
            "the entry does not judge a coin from before Genesis",
            &waits,
            &true,
        )
        .map_err(|why| format!("{why}: {ours:?}"));
    }
    let named = ENTRY_LEFT_OUT.iter().any(|(_, ids)| ids.contains(&id));
    same(
        "named with the rule that leaves it out of the entry",
        &named,
        &true,
    )
}

/// A row of `ef.jsonl` as `SpendingTransaction::from_plain_or_extended` reads it: a row the
/// column accepts is extended, with the column's transaction and txid; any other is the plain
/// transaction it is, or refused.
fn entry_reads(row: &Value, spec: &Value, reads: &mut [usize; 3]) -> Result<(), String> {
    let file = from_hex(str_of(row, "hex")).map_err(|e| e.to_string())?;
    let read = SpendingTransaction::from_plain_or_extended(&file);
    if spec["accept"] == true {
        let (tx, format) = read.map_err(|e| format!("the entry refuses the row: {e}"))?;
        same("the format", &format, &TxFormat::Extended)?;
        same(
            "the entry's txid",
            &tx.txid().to_string().as_str(),
            &str_of(spec, "txid"),
        )?;
        reads[0] += 1;
        return holds(&spec["tx"], &tx.plain_bytes());
    }
    match read {
        Ok((tx, format)) => {
            same("the format", &format, &TxFormat::Plain)?;
            reads[1] += 1;
            same("the plain bytes", &tx.plain_bytes(), &file)
        }
        Err(_) => {
            reads[2] += 1;
            Ok(())
        }
    }
}

/// Where a row's coin stands: the node writes `MEMPOOL_HEIGHT`, `0x7FFFFFFF`, for a coin that is
/// in no block (`src/protocol_era.h:14`, `src/txmempool.cpp:54`), and a height for any other.
fn origin_of(coin: &Value) -> CoinOrigin {
    match u32_of(coin, "height") {
        0x7FFF_FFFF => CoinOrigin::Unmined,
        height => CoinOrigin::MinedAt(height),
    }
}

/// The fee between two totals: of one coin and one output.
fn fee_between(row: &Value) -> Fee {
    let total = |key: &str| row[key].as_u64().unwrap();
    let input = TransactionInput::new(Txid::from_wire_bytes([1; 32]), 0);
    let output = TransactionOutput::new(total("valueOut"), LockingScript::new());
    let tx = Transaction::with_params(1, vec![input], vec![output], 0);
    let coin = CoinFacts::new(total("valueIn"), CoinOrigin::MinedAt(1));
    check_inputs(&tx, 1, |_, _| Some(coin)).map_err(|e| e.reject_reason())
}

// ============================================================================
// corpus/wire
// ============================================================================

/// The bytes a column's field holds: hex, or for a long field its length and sha256.
fn holds(field: &Value, bytes: &[u8]) -> Result<(), String> {
    if let Some(hex) = field.as_str() {
        return same("the bytes", &to_hex(bytes).as_str(), &hex);
    }
    let elided = &field["elided"];
    same(
        "the length",
        &Some(bytes.len() as u64),
        &elided["bytes"].as_u64(),
    )?;
    let digest = to_hex(&sha256(bytes));
    same("the sha256", &digest.as_str(), &str_of(elided, "sha256"))
}

/// The row's file, which every column line that reads one also writes back.
fn input(row: &Value, spec: &Value) -> Result<Vec<u8>, String> {
    let bytes = from_hex(str_of(row, "hex")).map_err(|e| e.to_string())?;
    if spec["codec"] == true {
        holds(&spec["reencode"], &bytes)?;
    }
    Ok(bytes)
}

/// What was written against the file: the same bytes, or the same bytes in another order.
fn written(ours: &[u8], file: &[u8]) -> Result<Option<Difference>, String> {
    if ours == file {
        return Ok(None);
    }
    let sorted = |bytes: &[u8]| {
        let mut bytes = bytes.to_vec();
        bytes.sort_unstable();
        bytes
    };
    if sorted(ours) == sorted(file) {
        Ok(Some(Difference::Reordered))
    } else {
        Err("other bytes are written back".to_owned())
    }
}

/// A row refused at the read: as the column has it, or a difference where the column reads it,
/// valid or not.
fn refused(spec: &Value) -> Option<Difference> {
    (spec["codec"] == true).then_some(Difference::Refused)
}

fn ef(row: &Value, spec: &Value) -> Result<Option<Difference>, String> {
    let file = input(row, spec)?;
    let Ok(tx) = Transaction::from_ef(&file) else {
        return Ok(refused(spec));
    };
    same("accepted", &true, &(spec["accept"] == true))?;
    same("the txid", &tx.id().as_str(), &str_of(spec, "txid"))?;
    holds(&spec["tx"], &tx.to_binary())?;
    let spent: Vec<Value> = tx
        .inputs()
        .iter()
        .map(|input| {
            let script = input.source_locking_script().map(|s| s.to_hex());
            serde_json::json!([input.source_satoshis(), script])
        })
        .collect();
    same("the outputs spent", &spent.as_slice(), &list(spec, "spent"))?;
    written(&tx.to_ef().map_err(|e| e.to_string())?, &file)
}

/// A BUMP as the column reads it: the height, the root and each flagged txid by offset, with the
/// root it leads to.
type BumpView = (u64, String, BTreeSet<(u64, String, String)>);

fn bump_view(bump: &MerklePath) -> Result<BumpView, String> {
    let root = |txid| match bump.compute_root(txid) {
        Ok(root) => Ok(root.to_string()),
        Err(e) => Err(e.to_string()),
    };
    let flagged = bump.path[0]
        .iter()
        .filter_map(|leaf| Some((leaf.offset, leaf.txid()?)));
    let txids = flagged.map(|(offset, txid)| Ok((offset, txid.to_string(), root(Some(txid))?)));
    let txids = txids.collect::<Result<_, String>>()?;
    Ok((u64::from(bump.block_height), root(None)?, txids))
}

fn bump(row: &Value, spec: &Value) -> Result<Option<Difference>, String> {
    let file = input(row, spec)?;
    let Ok(bump) = MerklePath::from_binary(&file) else {
        return Ok(refused(spec));
    };
    same("accepted", &true, &(spec["accept"] == true))?;
    let text = |leaf: &Value, key: &str| str_of(leaf, key).to_owned();
    let txids = list(spec, "txids").iter();
    let expected = (
        spec["height"].as_u64().unwrap(),
        text(spec, "root"),
        txids
            .map(|leaf| {
                (
                    leaf["offset"].as_u64().unwrap(),
                    text(leaf, "txid"),
                    text(leaf, "root"),
                )
            })
            .collect(),
    );
    let ours = bump_view(&bump)?;
    same("the BUMP", &ours, &expected)?;
    let bytes = bump.to_binary().map_err(|e| e.to_string())?;
    let again = MerklePath::from_binary(&bytes).map_err(|e| e.to_string())?;
    same("the BUMP read again", &bump_view(&again)?, &expected)?;
    written(&bytes, &file)
}

/// The `shape` of the TSC rows read from mainnet: the rows whose subject's place is judged.
const MAINNET: &str = "mainnet";
/// How many they are.
const TSC_MAINNET_ROWS: usize = 22;

/// The root of the BUMP a TSC row carries, for its subject: the header's, and the column's where
/// it reads the proof. For a row of mainnet, the subject's place in its block too, against the
/// header's root: the column's `index`, or [`Difference::Place`] where the path is a block of one
/// transaction, whose place is 0.
fn tsc(row: &Value, spec: &Value) -> Result<Option<Difference>, String> {
    let bump = MerklePath::from_hex(str_of(row, "bump_hex")).map_err(|e| e.to_string())?;
    let subject = Txid::from_hex(str_of(row, "subject")).map_err(|e| e.to_string())?;
    let root = bump
        .compute_root(Some(subject))
        .map_err(|e| e.to_string())?;
    let header = BlockHeader::from_hex(str_of(row, "header_hex")).map_err(|e| e.to_string())?;
    same(
        "the header's root",
        root.as_wire_bytes(),
        &header.merkle_root,
    )?;
    if spec["codec"] == true {
        same(
            "the root",
            &root.to_string().as_str(),
            &str_of(spec, "read_bump_root"),
        )?;
    }
    if str_of(row, "shape") != MAINNET {
        return Ok(None);
    }
    let place = bump
        .position_of(subject, MerkleHash::from_wire_bytes(header.merkle_root))
        .map_err(|e| e.to_string())?;
    if spec["index"].as_u64() == Some(place) {
        return Ok(None);
    }
    let alone = matches!(bump.path.as_slice(), [level] if level.len() == 1);
    same("a path of one level and one leaf", &alone, &true)?;
    same("the position in a block of one transaction", &place, &0)?;
    Ok(Some(Difference::Place))
}

/// A BEEF as the column reads it: the version, each BUMP's height and root, and each entry's
/// kind, BUMP index, place in the block and txid.
fn beef_view(beef: &Beef) -> Result<Value, String> {
    let mut bumps = Vec::new();
    for bump in beef.bumps() {
        let (height, root, _) = bump_view(bump)?;
        bumps.push(serde_json::json!({ "height": height, "root": root }));
    }
    let entry = |tx: &bsv_rs::transaction::BeefTx| {
        let index = tx.bump_index();
        let place = |at: usize| {
            let mut leaves = beef.bumps().get(at)?.path[0].iter();
            let leaf = leaves.find(|leaf| leaf.txid() == Some(tx.txid()))?;
            let bump = &bumps[at];
            Some(serde_json::json!({
                "height": bump["height"], "index": leaf.offset, "root": bump["root"],
            }))
        };
        // an index that leads to no place in a block is the column's "unresolved"
        let mined = index.map(|at| place(at).unwrap_or_else(|| "unresolved".into()));
        let kind = match (tx.is_txid_only(), index) {
            (true, _) => "txid",
            (false, Some(_)) => "raw+bump",
            (false, None) => "raw",
        };
        serde_json::json!({ "bump": index, "kind": kind, "mined": mined, "txid": tx.id() })
    };
    let txs: Vec<Value> = beef.txs().iter().map(entry).collect();
    Ok(serde_json::json!({ "version": beef.version & 0xffff, "bumps": bumps, "txs": txs }))
}

/// The entries of a view in one order, for a comparison across a writer's sort.
fn by_txid(mut view: Value) -> Value {
    let txs = view["txs"].as_array_mut().unwrap();
    txs.sort_by_key(|tx| tx["txid"].to_string());
    view
}

fn beef(row: &Value, spec: &Value) -> Result<Option<Difference>, String> {
    let file = input(row, spec)?;
    let Ok(mut beef) = Beef::from_binary(&file) else {
        return Ok(refused(spec));
    };
    let view = beef_view(&beef)?;
    for key in ["version", "bumps", "txs"] {
        same(key, &view[key], &spec[key])?;
    }
    let subject = beef.atomic_txid.map(|txid| txid.to_string());
    same(
        "the subject",
        &subject.as_deref(),
        &spec["subject"].as_str(),
    )?;
    let bytes = match beef.atomic_txid {
        None => beef.clone().to_binary().map_err(|e| e.to_string())?,
        Some(subject) => match ancestry_written(&mut beef.clone(), subject, spec)? {
            Ok(bytes) => bytes,
            Err(difference) => return verdict(&mut beef, spec, Some(difference)),
        },
    };
    let again = Beef::from_binary(&bytes).map_err(|e| e.to_string())?;
    same(
        "the BEEF read again",
        &by_txid(beef_view(&again)?),
        &by_txid(view),
    )?;
    let order = written(&bytes, &file)?;
    verdict(&mut beef, spec, order)
}

/// The validity against the column's, over what the writer showed.
fn verdict(
    beef: &mut Beef,
    spec: &Value,
    written: Option<Difference>,
) -> Result<Option<Difference>, String> {
    match (beef.is_valid(true), spec["accept"] == true) {
        (false, true) if written.is_none() => Ok(Some(Difference::NotValid)),
        (ours, theirs) => same("valid", &ours, &theirs).map(|()| written),
    }
}

/// The Atomic BEEF of `subject`, whose entries are the subject's ancestry as the column lists
/// it; the difference when that is not every entry of the file, or when the column lists none,
/// the subject missing, and the writer refuses.
fn ancestry_written(
    beef: &mut Beef,
    subject: Txid,
    spec: &Value,
) -> Result<Result<Vec<u8>, Difference>, String> {
    let expected: BTreeSet<&str> = list(spec, "ancestry")
        .iter()
        .map(|id| id.as_str().unwrap())
        .collect();
    if expected.is_empty() {
        let refused = beef.to_binary_atomic(subject).is_err();
        return same("no subject to write", &refused, &true).map(|()| Err(Difference::Unwritten));
    }
    let bytes = beef.to_binary_atomic(subject).map_err(|e| e.to_string())?;
    let kept = Beef::from_binary(&bytes).map_err(|e| e.to_string())?;
    let kept: Vec<String> = kept.txs().iter().map(|tx| tx.id()).collect();
    same(
        "the ancestry",
        &kept.iter().map(String::as_str).collect(),
        &expected,
    )?;
    let whole = kept.len() == beef.txs().len();
    same(
        "within the subject's ancestry",
        &whole,
        &(spec["scoped"] == true),
    )?;
    Ok(whole.then_some(bytes).ok_or(Difference::AncestryAlone))
}

// ============================================================================
// The tests
// ============================================================================

/// Every file with a table row.
fn every_file() -> Vec<&'static str> {
    files().into_iter().filter(|file| *file != COLUMN).collect()
}

#[test]
fn every_row_is_judged_or_listed_as_waiting() {
    let Some(dir) = spec_dir() else { return };
    let corpus = load(&dir).unwrap();
    let run = run(&corpus, &every_file());
    let (judged, waiting) = (run.judged.values().sum(), run.waiting.values().sum());
    println!("judged {judged} rows, waiting {waiting}");
    println!("  the unspent set of {} rows", run.utxo_sets);
    for ((file, kind), rows) in &run.judged {
        println!("  judged {file} {kind} {rows}");
    }
    for ((file, kind), rows) in &run.waiting {
        println!("  waiting {file} {kind} {rows}");
    }
    for (difference, id) in &run.differences {
        println!("  difference {difference:?} {id}");
    }
    assert!(run.faults.is_empty(), "{}", run.faults.join("\n"));
    assert_eq!((judged, waiting), (JUDGED_ROWS, WAITING_ROWS));
    assert_eq!(run.utxo_sets, UTXO_SETS);
    println!(
        "  the entry: ef.jsonl read as extended, plain, refused {:?}; utxo.jsonl decided {}, \
         a coin from before Genesis {}",
        run.entry_reads, run.entry_rows[0], run.entry_rows[1]
    );
    assert_eq!(run.entry_reads, ENTRY_READS);
    let left_out: usize = ENTRY_LEFT_OUT.iter().map(|(_, ids)| ids.len()).sum();
    assert_eq!(
        (run.entry_rows, left_out),
        ([ENTRY_DECIDES.len(), ENTRY_BEFORE_GENESIS.len()], 36)
    );
    let mainnet = |line: &&str| json(line)["shape"] == MAINNET;
    let places = corpus[TSC].lines().filter(mainnet).count();
    println!("  the place in its block of {places} TSC rows and every row of {PATHS}");
    assert_eq!(places, TSC_MAINNET_ROWS);
    let utxo: Vec<Value> = corpus[UTXO].lines().map(json).collect();
    let applied = utxo.iter().filter(|row| row["kind"] == "apply").count();
    assert_eq!(
        applied,
        ENTRY_DECIDES.len() + ENTRY_BEFORE_GENESIS.len() + left_out
    );
    let entry_ids = ENTRY_DECIDES.iter().chain(ENTRY_BEFORE_GENESIS);
    for id in entry_ids.chain(ENTRY_LEFT_OUT.iter().flat_map(|(_, ids)| *ids)) {
        assert!(utxo.iter().any(|row| row["id"] == *id), "{id}: no such row");
    }
    for id in BLOCKS_NOT_ASKED.iter().flat_map(|(_, ids)| *ids) {
        let row = format!("\"id\":\"{id}\"");
        let held = [BLOCK, FINALITY]
            .iter()
            .any(|file| corpus[file].contains(&row));
        assert!(held, "{id}: no such row");
        println!("  a block not asked {id}");
    }
    for id in NOT_ASKED.iter().flat_map(|(_, ids)| *ids) {
        assert!(utxo.iter().any(|row| row["id"] == *id), "{id}: no such row");
    }
    assert_eq!(
        (run.next_bits_answered, run.next_bits_missing),
        (NEXT_BITS_ANSWERED, NEXT_BITS_MISSING_ANCESTOR)
    );
    println!("mainnet headers {:?}", run.in_context);
    assert_eq!(run.in_context, IN_CONTEXT);
}

/// The faults of the corpora with one file's text changed by `edit`.
fn planted(corpus: &Corpus, file: &'static str, edit: impl FnOnce(&str) -> String) -> Vec<String> {
    let mut corpus = Corpus::from([(file, corpus[file].clone())]);
    let text = edit(&corpus[file]);
    assert_ne!(text, corpus[file], "{file}: nothing planted");
    corpus.insert(file, text);
    run(&corpus, &[file]).faults
}

/// `text` with the first digit after `key` changed.
fn other_digit(text: &str, key: &str) -> String {
    let at = text.find(key).unwrap() + key.len();
    let digit = if &text[at..=at] == "0" { "1" } else { "0" };
    format!("{}{digit}{}", &text[..at], &text[at + 1..])
}

#[test]
fn a_fault_in_a_corpus_is_red() {
    let Some(dir) = spec_dir() else { return };
    let corpus = load(&dir).unwrap();
    // what is planted in has no fault of its own
    let planted_in = [SUBTREE, FINALITY, UTXO, ERAS, BLOCK, PATHS];
    assert_eq!(run(&corpus, &planted_in).faults, Vec::<String>::new());

    // one hex digit of an expected root
    let faults = planted(&corpus, SUBTREE, |t| {
        other_digit(t, "\"reference_root\":\"")
    });
    assert!(
        faults.len() == 1 && faults[0].contains("the root"),
        "{faults:?}"
    );
    // the mutation flag of a list whose last leaves repeat, read as false
    let faults = planted(&corpus, SUBTREE, |t| {
        t.replacen(
            "\"reference_mutated\":true",
            "\"reference_mutated\":false",
            1,
        )
    });
    assert!(
        faults.len() == 1 && faults[0].contains("the mutation flag"),
        "{faults:?}"
    );
    // an expected finality, tip status and fee, an expected refusal, and an unspent set: one that
    // holds an output the node leaves out, one that lacks an output it stores on each side of the
    // Genesis height, and one of a row that waits
    for (file, row, from, to, what) in [
        (
            FINALITY,
            "\"id\":\"finality/lock-zero\"",
            "\"expected\":true",
            "\"expected\":false",
            "final",
        ),
        (
            FINALITY,
            "\"id\":\"tip/mtp-above\"",
            "\"status\":\"final\"",
            "\"status\":\"heldNonFinal\"",
            "the status",
        ),
        (
            UTXO,
            "\"id\":\"value/below-output\"",
            "bad-txns-in-belowout",
            "bad-txns-fee-negative",
            "the reason",
        ),
        (
            UTXO,
            "\"id\":\"coinbase/depth-100\"",
            "\"fee\":1,",
            "\"fee\":2,",
            "the fee",
        ),
        (
            UTXO,
            "\"id\":\"outputs/return-height-9\"",
            "\"state\":[]",
            "\"state\":[{\"hash\":\"44ae70094f8077c716bb005fad10672c042fc345212c3644ac715de34ccd5197\",\"height\":9,\"index\":0,\"isCoinbase\":false,\"isConfiscation\":false,\"script\":\"6a\",\"value\":9}]",
            "the unspent set",
        ),
        (
            UTXO,
            "\"id\":\"outputs/return-height-10\"",
            "\"script\":\"6a\",\"value\":9}],",
            "\"script\":\"6a\",\"value\":8}],",
            "the unspent set",
        ),
        (
            UTXO,
            "\"id\":\"outputs/true-height-9\"",
            "\"height\":9,\"index\":0",
            "\"height\":8,\"index\":0",
            "the unspent set",
        ),
        (
            UTXO,
            "\"id\":\"confiscation-tx/whitelisted-bypass\"",
            "\"height\":1200,\"index\":1",
            "\"height\":1200,\"index\":0",
            "the unspent set",
        ),
        // a block's reason, and whether a damaged copy may earn it; a coinbase's fees; a block's
        // finality; and whether signature operations are counted (#1849)
        (
            BLOCK,
            "\"id\":\"block/root-before-duplicate\"",
            "\"reason\":\"bad-txnmrklroot",
            "\"reason\":\"bad-txns-duplicate",
            "the reason",
        ),
        (
            BLOCK,
            "\"id\":\"block/duplicate-suffix\"",
            "\"corruptionPossible\":true",
            "\"corruptionPossible\":false",
            "a damaged copy",
        ),
        (
            BLOCK,
            "\"id\":\"context/finality-before-height\"",
            "\"reason\":\"bad-txns-nonfinal",
            "\"reason\":\"bad-cb-height",
            "the reason",
        ),
        (
            BLOCK,
            "\"id\":\"reward/limit-plus-0\"",
            "\"fees\":7",
            "\"fees\":6",
            "the status",
        ),
        (
            FINALITY,
            "\"id\":\"block/csv-mtp-equal\"",
            "\"csvHeight\":5",
            "\"csvHeight\":6",
            "the status",
        ),
        (
            ERAS,
            "\"id\":\"eras/regtest-csv-cutoff-at\"",
            "\"cutoff\":1700000300",
            "\"cutoff\":1700000301",
            "below the cutoff",
        ),
        (
            ERAS,
            "\"id\":\"eras/mainnet-genesis-era-at\"",
            "\"blockSigOpsCounted\":false",
            "\"blockSigOpsCounted\":true",
            "counted",
        ),
        // the entry (#1848): a fee and a script it decides, and a coin it does not judge
        (
            UTXO,
            "\"id\":\"scripts/true\"",
            "\"fee\":1,",
            "\"fee\":2,",
            "the entry's answer",
        ),
        (
            UTXO,
            "\"id\":\"scripts/false\"",
            "\"script\":\"00\"",
            "\"script\":\"51\"",
            "the entry's answer",
        ),
        (
            UTXO,
            "\"id\":\"value/below-output\"",
            "\"height\":1,",
            "\"height\":11,",
            "the entry does not judge a coin from before Genesis",
        ),
    ] {
        let faults = planted(&corpus, file, |t| {
            let line = t.lines().find(|line| line.contains(row)).unwrap();
            let changed = line.replacen(from, to, 1);
            assert_ne!(line, changed, "{row}");
            t.replacen(line, &changed, 1)
        });
        assert!(faults.iter().any(|f| f.contains(what)), "{row}: {faults:?}");
    }
    // an expected median, an expected `nBits` of regtest, a header's reason, a version's and a
    // subsidy
    let median = "\"id\":\"median/eleven-unsorted\"";
    for (file, row, key, what) in [
        (FINALITY, median, "\"expected\":", "the median"),
        (
            ERAS,
            "\"case\":\"regtest-bits\"",
            "\"bits\":[\"",
            "the bits",
        ),
        (
            BLOCK,
            "\"id\":\"header/version-bip34\"",
            "\"reason\":\"bad-version(0x",
            "the reason",
        ),
        (
            ERAS,
            "\"id\":\"eras/mainnet-bip34-version-at\"",
            "\"reason\":\"bad-version(0x",
            "the reason",
        ),
        (
            BLOCK,
            "\"id\":\"subsidy/6930000\"",
            "\"expected\":",
            "the subsidy",
        ),
    ] {
        let faults = planted(&corpus, file, |t| {
            let (before, row_on) = t.split_at(t.find(row).unwrap());
            format!("{before}{}", other_digit(row_on, key))
        });
        assert!(faults.len() == 1 && faults[0].contains(what), "{faults:?}");
    }
    // the index of a row of mainnet paths, and in the column the index of a TSC row and the
    // index of the row whose block has one transaction, made the place this crate answers
    let faults = planted(&corpus, PATHS, |t| other_digit(t, "\"index\":"));
    assert!(
        faults.len() == 1 && faults[0].contains("the position"),
        "{faults:?}"
    );
    for (from, to, what) in [
        (
            "\"id\": \"tsc-004\", \"impl\": \"spec\", \"index\": 1",
            "\"id\": \"tsc-004\", \"impl\": \"spec\", \"index\": 0",
            "tsc-004: a path of one level and one leaf",
        ),
        (
            "\"id\": \"tsc-001\", \"impl\": \"spec\", \"index\": 1",
            "\"id\": \"tsc-001\", \"impl\": \"spec\", \"index\": 0",
            "tsc-001: Place is named and no longer occurs",
        ),
    ] {
        let mut corpus = corpus.clone();
        assert_eq!(
            run(&corpus, &[EF, BUMP, BEEF, ATOMIC, TSC]).faults,
            Vec::<String>::new()
        );
        let column = corpus[COLUMN].replacen(from, to, 1);
        assert_ne!(column, corpus[COLUMN], "{from}: nothing planted");
        corpus.insert(COLUMN, column);
        let faults = run(&corpus, &[EF, BUMP, BEEF, ATOMIC, TSC]).faults;
        assert!(faults.len() == 1 && faults[0].contains(what), "{faults:?}");
    }
    // a row gone, of a judged file and of a waiting kind
    for (file, row, what) in [
        (PATHS, "\"index\":", "judged"),
        (BLOCK, "\"kind\":\"ttor\"", "waiting"),
    ] {
        let faults = planted(&corpus, file, |t| {
            let gone = t.lines().find(|line| line.contains(row)).unwrap();
            t.replacen(&format!("{gone}\n"), "", 1)
        });
        assert!(faults.len() == 1 && faults[0].contains(what), "{faults:?}");
    }
    // a kind no function judges and the list of the waiting does not hold
    let faults = planted(&corpus, FINALITY, |t| {
        format!("{t}{{\"id\":\"planted\",\"kind\":\"planted\"}}\n")
    });
    assert!(
        faults.len() == 1 && faults[0].contains("Some(1) rows waiting, None"),
        "{faults:?}"
    );
    // a file gone
    let mut short = corpus.clone();
    short.remove(BLOCKS);
    let faults = run(&short, &[BLOCKS]).faults;
    assert!(faults.contains(&format!("{BLOCKS}: missing")), "{faults:?}");
    let why = load(&dir.join("corpus")).unwrap_err();
    assert!(why.contains(".jsonl"), "{why}");
    // a checkout at another commit, and a folder that is no checkout
    let pin = pinned_commit();
    assert_eq!(checkout_refusal(&dir, &pin), None);
    let other = "0".repeat(40);
    let why = checkout_refusal(&dir, &other).unwrap();
    assert!(why.contains(&pin) && why.contains(&other), "{why}");
    let why = checkout_refusal(&dir.join("no-such-folder"), &pin).unwrap();
    assert!(why.contains("no git checkout"), "{why}");
}

/// A difference not named, and a named one that no longer occurs, are red.
#[test]
fn the_named_differences_are_exactly_those_found() {
    let found = || Run {
        differences: NAMED
            .iter()
            .flat_map(|(what, _, ids)| ids.iter().map(|id| (*what, (*id).to_owned())))
            .collect(),
        ..Run::default()
    };
    assert_eq!(found().differences.len(), 71);
    assert_eq!(found().finish_wire(NAMED).faults, Vec::<String>::new());

    let mut gone = found();
    gone.differences
        .remove(&(Difference::Refused, "bump-031".to_owned()));
    let faults = gone.finish_wire(NAMED).faults;
    assert_eq!(faults, ["bump-031: Refused is named and no longer occurs"]);

    let mut added = found();
    added
        .differences
        .insert((Difference::Refused, "bump-001".to_owned()));
    let faults = added.finish_wire(NAMED).faults;
    assert_eq!(faults, ["bump-001: Refused, a difference not named"]);
}

/// Why the `vectors` step of `ci.yml`, or the gate of that name, could pass with these corpora
/// unread: every other run of this file says SKIP without `BSV_SPEC_DIR`.
fn wiring_faults(ci: &str, gates: &str) -> Vec<String> {
    let mut faults = Vec::new();
    let mut want = |held: bool, what: &str| {
        if !held {
            faults.push(what.to_owned());
        }
    };
    let part = |text: &str, from: &str, to: &str| -> String {
        let rest = text.split_once(from).map_or("", |(_, rest)| rest);
        rest.split_once(to)
            .map_or(rest, |(part, _)| part)
            .to_owned()
    };
    let checks = part(ci, "\n  checks:\n", "\n      - name: fixtures\n");
    let env = "\n      BSV_SPEC_DIR: ${{ github.workspace }}/bsv-script-lean\n";
    want(checks.contains(env), "the job names no checkout");
    let checkout = part(
        &checks,
        "- name: Check out the specification's corpora\n",
        "\n\n",
    );
    for line in [
        "repository: Calhooon/bsv-script-lean",
        "ref: ${{ steps.spec.outputs.pin }}",
        "path: bsv-script-lean",
    ] {
        want(checkout.contains(line), line);
    }
    for file in files() {
        let listed = checkout
            .lines()
            .any(|line| line.trim() == format!("/{file}"));
        want(listed, file);
    }
    let step = part(&checks, "- name: vectors\n", "\n      - name: ");
    let guard = format!("\n          test -f \"$BSV_SPEC_DIR/{COLUMN}\"\n");
    want(
        step.contains(&guard),
        "the step does not refuse a run without the checkout",
    );
    let runs = step.lines().any(|line| {
        line.starts_with("          cargo test --all-features ")
            && line.contains(" --test spec_corpora ")
    });
    want(runs, "the step does not run this file");
    for word in ["continue-on-error", "|| true", "exit 0"] {
        want(!step.contains(word), word);
    }
    let gate = part(gates, "\nname = \"vectors\"\n", "\n\n");
    want(
        gate.contains("\"env BSV_SPEC_DIR\""),
        "the gate does not ask for the checkout",
    );
    faults
}

#[test]
fn the_vectors_step_reads_the_corpora() {
    let read = |file: &str| {
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(file)).unwrap()
    };
    let (ci, gates) = (
        read(".github/workflows/ci.yml"),
        read("tools/gates/gates.toml"),
    );
    assert_eq!(wiring_faults(&ci, &gates), Vec::<String>::new());

    let guard = format!("          test -f \"$BSV_SPEC_DIR/{COLUMN}\"\n");
    for (from, to) in [
        ("      BSV_SPEC_DIR: ${{", "      BSV_OTHER_DIR: ${{"),
        ("ref: ${{ steps.spec.outputs.pin }}", "ref: main"),
        ("            /corpus/chain/eras/eras.jsonl\n", ""),
        (guard.as_str(), ""),
        (" --test spec_corpora ", " "),
        (guard.as_str(), "          exit 0\n"),
        (
            "        id: vectors\n",
            "        id: vectors\n        continue-on-error: true\n",
        ),
    ] {
        let planted = ci.replacen(from, to, 1);
        assert_ne!(planted, ci, "{from:?} is not in ci.yml");
        assert_ne!(
            wiring_faults(&planted, &gates),
            Vec::<String>::new(),
            "{from:?}"
        );
    }
    let planted = gates.replacen("\"env BSV_SPEC_DIR\"", "\"corpus\"", 1);
    assert_ne!(wiring_faults(&ci, &planted), Vec::<String>::new());
}

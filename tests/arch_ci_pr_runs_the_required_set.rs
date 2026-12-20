//! A pull request and a push run exactly their line's required set; a dispatch and a tag's
//! call run every job of ci.yml and the whole test matrix.
//!
//! The keeper's rule for every public repository of the stack, the owner's
//! word behind it (2026-10-26 for a pull request, 2026-10-27 for a push): the
//! jobs a pull request runs are exactly the required contexts of its base
//! line's branch protection (`main`, the only line, #1357), and a push to `main` runs the same set,
//! less the contexts that read a pull request ([`PULL_REQUEST_ONLY`]); a push
//! runs only when it changes a file the caches are keyed on ([`PUSH_PATHS`]),
//! and a scheduled run on `main` runs a push's set less [`SCHEDULE_ABSENT`]. A job
//! that runs but cannot refuse is load on GitHub and noise; a job that could
//! refuse but is not required is a hole. The jobs a required job `needs` are
//! part of it (`Plan pinned dependents` and each `dependent (<id>)` decide
//! `dependents`). A dispatch on any branch (the nightly's, one by hand) and a
//! tag's call from release.yml (its event the tag's push) run every job, save
//! the few named in [`NOT_ON_THE_FULL_SET`], and every cell of the test
//! matrix. The jobs that judge something other than the commit live in
//! workflows of their own (bench.yml, msrv.yml, features.yml, machete.yml,
//! docs.yml for actionlint, which the `workflows` step of `checks` also runs
//! since #1340), which no push and no pull request starts.
//! Documentation belongs to ci.yml's required set (#515), a step of `checks`
//! since the small gates were bundled into `lint` and `checks` (docs/lanes/ci-speed-2.md).
//!
//! This guard reads `.github/workflows/*.yml` (no network, no environment)
//! at the string level and evaluates each job's `if:` and its
//! matrix for an event. The parser is small and its limits are deliberate: a
//! job is a two-space key under `jobs:`; it reads the job's `name:`, `if:`
//! (inline or a `>-` block), `needs:` (one id or a flow list) and the keys of
//! `strategy.matrix` written as a flow list or as
//! `${{ fromJSON(<condition> && '<json list>' || '<json list>') }}`; a matrix
//! with `include:` or `exclude:` is refused as unreadable, and a matrix
//! written as one expression (`dependent-check`'s plan output) is unknown. An
//! expression is read in three values (true, false, unknown): `github.*`
//! takes the event's values, `inputs.*` is empty on a pull request,
//! `always()` is true, `startsWith` of two known strings is read as GitHub
//! reads it (ignoring case), every other context or function (`needs.*`,
//! `contains(github.event.pull_request.body, ..)`) is unknown. An unknown
//! required job is a refusal (it is not proven to run) and an unknown job
//! outside the set is one too (it is not proven to stay off).
//!
//! The combined wasm32 slice's probe in `checks`, a job of every pull request (#1354): the job
//! names its compiler by number in `PROBE_TOOLCHAIN`, the number the combined ceiling's record in
//! `docs/wasm-budgets.json` was taken under, and installs it before `stable`, which stays the
//! default of every other gate (`probe_pin_refusals`).
//!
//! The library on the minimum compiler in `checks`, so on every pull request: the step `msrv`
//! reads the compiler's number from `Cargo.toml`'s `rust-version` when it runs, names no other,
//! installs it beside `stable` without making it a default, resolves as msrv.yml resolves and
//! runs each of msrv.yml's `cargo check` lines under it (`msrv_step_refusals`); its lines are
//! `MSRV_STEP` byte for byte, so any edit of the step moves that pin in the same diff
//! (`msrv_step_pin_refusals`).
//!
//! Four of the set's contexts judge what a change reaches, `tests (32-bit, affected)` and
//! `fuzz corpus replay` (required since both were green on `main`'s tip, decided on
//! 2026-12-14), `tests (feature sets)` and `tests (windows, affected)` (#1772, required since
//! both were green on the group whose head was `main`'s tip `d620f12b`, decided on
//! 2026-12-20); beside the set, a pull request and a group of the merge queue run the jobs of
//! [`BESIDE_THE_SET`], the shards each of the three sharded ones reads and the Windows run's
//! plan, each proven to run on both events.
//!
//! Beside the set: every `test_*.py` under `.github/scripts` is named by a `unittest discover`
//! line of a job a pull request runs, so no scripts test is run by a scheduled workflow alone.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/action_pins.rs"]
mod action_pins;
#[path = "support/grown_909.rs"]
mod grown;
#[path = "arch_support/rules.rs"]
mod rules;
#[path = "support/sharded_check.rs"]
mod sharded_check;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

/// The App's check `sibling-judge` (RELEASING.md step 25), required on `main`, does not belong
/// in [`REQUIRED_ON_MAIN`]: no workflow job reports that context (the App posts it;
/// `tests/arch_ci_sibling_judge_97.rs` refuses a job of that id or name), and this guard proves
/// each entry by a job of `ci.yml`, so it would refuse the name there as a context nothing runs.
///
/// `main`'s required contexts that `ci.yml` reports, not a live snapshot. `main` is the only line
/// (#1357): ci.yml's triggers name no other branch and no condition reads another line's ref
/// (`tests/arch_ci_lines.rs`). The speed cut's five: `lint` carries Rustfmt, Clippy, deny and
/// ratchet, `checks` carries vectors, fixtures, front page, secrets, Documentation and wasm32
/// (combined), each a step with its own `PASS`/`FAIL` line. The two after them judge what a
/// change reaches where the five do not (what the north star asks: one implementation on native
/// and wasm32, a 32-bit target, every public behaviour pinned by a test): the tests on i686 and
/// the checked-in corpus of each fuzz target, each one context for its three shards of
/// [`BESIDE_THE_SET`]; then every test, bench and example built under each slice of the Clippy
/// step, and the tests the change reaches run on Windows, one context for its plan and three
/// shards of [`BESIDE_THE_SET`] (#1772); a dispatch and a tag's call run none of the four
/// ([`NOT_ON_THE_FULL_SET`]).
const REQUIRED_ON_MAIN: &[&str] = &[
    "Test Suite (ubuntu-latest, stable)",
    "lint",
    "checks",
    "dependents",
    "semver",
    "tests (32-bit, affected)",
    "fuzz corpus replay",
    "tests (feature sets)",
    "tests (windows, affected)",
];

/// Required contexts a push cannot run, with the reason: (context, reason).
/// A push to a line runs every other required context of the line, nothing else: so
/// `tests (32-bit, affected)`, `fuzz corpus replay`, `tests (feature sets)` and
/// `tests (windows, affected)` are no entries, since a push to main and the scheduled run run
/// each on the whole tree and save the caches a pull request restores.
const PULL_REQUEST_ONLY: &[(&str, &str)] = &[(
    "semver",
    "it reads the pull request's base; no push has one",
)];

/// The paths a push to a line runs `ci.yml` for, exactly, in the order ci.yml writes them: the
/// files the cache steps' keys are made of, as [`cache_key_paths`] derives them from ci.yml's
/// cache steps and the action's rule. A push changing none of them reached the line through a
/// pull request that ran the required set on the tree that merges, so its run judged that tree
/// a second time and saved no cache a pull request lacked.
const PUSH_PATHS: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    ".cargo/config.toml",
    "rust-toolchain",
    "rust-toolchain.toml",
    "**/.cargo/config.toml",
    "**/rust-toolchain",
    "**/rust-toolchain.toml",
    "tests/sibling/PIN",
    "fuzz/Cargo.toml",
    "fuzz/Cargo.lock",
    "fuzz/**/.cargo/config.toml",
    "fuzz/**/rust-toolchain",
    "fuzz/**/rust-toolchain.toml",
    ".github/workflows/nightly.yml",
    ".github/workflows/ci.yml",
];

/// A workspace a cache step names whose files are not this tree's: (its root, the file of this
/// tree that names the commit it is checked out at, reason). A change to its key's files reaches
/// this repository only as a change of that file.
const OUTSIDE_WORKSPACES: &[(&str, &str, &str)] = &[(
    "sibling/harness",
    "tests/sibling/PIN",
    "the node oracle's harness, a checkout of another repository at the commit the pin names",
)];

/// The one commit of `Swatinem/rust-cache` whose hashing rule (`src/config.ts`, the lines
/// [`cache_key_paths`] cites) the push paths are derived by: a cache step pinned to another
/// commit is refused until the rule is read again at that commit and this constant moved.
const RUST_CACHE_PIN: &str = "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0";

/// The `with:` inputs of `Swatinem/rust-cache` that make its key (`src/config.ts` at the commit
/// ci.yml pins, `d1527c8f`, v2.9.3: `prefix-key`, `shared-key`, `key` and `add-job-id-key` at
/// lines 73-85, `env-vars` at line 112, `add-rust-environment-hash-key` at lines 129 and 156,
/// `workspaces` at lines 145-152), and of `actions/cache`, `actions/cache/save` and
/// `actions/cache/restore` (`key`).
const KEY_INPUTS: &[&str] = &[
    "prefix-key",
    "shared-key",
    "key",
    "add-job-id-key",
    "env-vars",
    "add-rust-environment-hash-key",
    "workspaces",
];

/// The scheduled run's times, on the default branch (`main`): it keeps the caches a pull request
/// into main restores current where no push changes a key's file (a dependency's compatible
/// release moves the resolved lockfile, a new stable moves the toolchain's version, and an entry
/// unread for seven days is evicted).
const SCHEDULE_CRONS: &[&str] = &["17 5 * * *", "17 17 * * *"];

/// Required contexts of main a scheduled run leaves out beside [`PULL_REQUEST_ONLY`], with the
/// reason: (context, reason). The scheduled run is a push to main's set less these.
const SCHEDULE_ABSENT: &[(&str, &str)] = &[(
    "dependents",
    "it restores and saves no cache; every pull request into main, a dispatch and a tag's call run it",
)];

/// Jobs a push to main and the scheduled run on main run beside the required set, with the
/// reason: (job id, reason). Each saves a cache under the key a pull request's job restores, in
/// the line's scope, since a pull request's own cache is read by that pull request's re-runs
/// alone; `semver-tool-seed` judges nothing, and the shards and the Windows run's plan, also in
/// [`BESIDE_THE_SET`], run the whole suite or replay every target as they save, the plan
/// planning the whole suite. None reports a required context: `tests-feature-sets` and
/// `tests-windows-affected`, which report two, run there as required contexts a push runs. Each
/// is proven to run on a push to
/// main and the scheduled run (an entry whose job does not is refused as stale), stays off a
/// pull request unless it is also in [`BESIDE_THE_SET`], and off the full set by
/// [`NOT_ON_THE_FULL_SET`].
const PUSH_SEEDS: &[(&str, &str)] = &[
    (
        "semver-tool-seed",
        "it saves the semver tool under the key `semver` restores; no pull request can seed another (#696)",
    ),
    (
        "tests-32-bit-shards",
        "its whole run on main saves the 32-bit build under the key its pull requests' shards restore",
    ),
    (
        "fuzz-corpus-shards",
        "its whole replay on main saves each shard's build under the key that shard restores on a pull request",
    ),
    (
        "tests-windows-plan",
        "it plans the whole suite on main for the Windows shards, which need it",
    ),
    (
        "tests-windows-shards",
        "its whole run on main saves the Windows build under the key its pull requests' shards restore (#1772)",
    ),
];

/// Jobs a pull request into main and a group of its merge queue run beside main's required set,
/// with the reason: (job id, reason). The shards and the plan report no context main requires:
/// the required `tests (32-bit, affected)`, `fuzz corpus replay` and `tests (windows, affected)`
/// each read their result and are red unless every one is green. Each is
/// proven to run on both events (an entry whose job does not is refused), runs on a push to main
/// and the scheduled run as a [`PUSH_SEEDS`] entry, and stays off the full set by
/// [`NOT_ON_THE_FULL_SET`].
const BESIDE_THE_SET: &[(&str, &str)] = &[
    (
        "tests-32-bit-shards",
        "the tests the change reaches on i686, a third each: a test whose answer depends on the width of `usize` passes on every 64-bit runner",
    ),
    (
        "fuzz-corpus-shards",
        "the corpus of each fuzz target the change reaches, its sanitizer and feature sets dealt over three runners, each set's library built once",
    ),
    (
        "tests-windows-plan",
        "the plan the Windows shards read, made on Linux, where the planner writes paths as git does",
    ),
    (
        "tests-windows-shards",
        "the tests the change reaches on Windows, a third each: a test that reads a path or a symbol as one platform writes it passes on every Linux runner (#1772)",
    ),
];

/// The jobs that judge what a change reaches, by id: the four that report the contexts of
/// [`REQUIRED_ON_MAIN`] and the shards and the plan of [`BESIDE_THE_SET`]. None may pass on a failure
/// (`soft_refusals`).
const REACH_JOBS: &[&str] = &[
    "tests-32-bit-shards",
    "tests-32-bit-affected",
    "fuzz-corpus-shards",
    "fuzz-corpus",
    "tests-feature-sets",
    "tests-windows-plan",
    "tests-windows-shards",
    "tests-windows-affected",
];

/// Jobs a dispatch or a tag's call does not run, with the reason: (job id,
/// event label or `*` for every one, reason). Nothing else belongs here: an
/// entry naming no job, or a job that runs (or may) on an event it covers, is
/// refused (#347).
const NOT_ON_THE_FULL_SET: &[(&str, &str, &str)] = &[
    (
        "semver",
        "*",
        "it reads the pull request's base; no dispatch and no tag has one",
    ),
    (
        "semver-tool-seed",
        "*",
        "a push to a line seeds the line's cache; a dispatch's or a tag's seeds none a pull request reads",
    ),
    (
        "tests-32-bit-shards",
        "*",
        "it reads a change's diff, which no dispatch and no tag has; features.yml's `tests (32-bit)` runs the whole suite there",
    ),
    (
        "tests-32-bit-affected",
        "*",
        "the one context of the shards, which run on no dispatch and no tag",
    ),
    (
        "fuzz-corpus-shards",
        "*",
        "it reads a change's diff, which no dispatch and no tag has; the nightly's fuzz job runs every target from its corpus",
    ),
    (
        "fuzz-corpus",
        "*",
        "the one context of the corpus replay's shards, which run on no dispatch and no tag",
    ),
    (
        "tests-feature-sets",
        "*",
        "it reads a change's diff, which no dispatch and no tag has; features.yml's step builds every target under each Clippy slice there",
    ),
    (
        "tests-windows-plan",
        "*",
        "the plan of the Windows shards, which run on no dispatch and no tag",
    ),
    (
        "tests-windows-shards",
        "*",
        "it reads a change's diff, which no dispatch and no tag has; the whole test matrix runs the Windows cells there",
    ),
    (
        "tests-windows-affected",
        "*",
        "the one context of the Windows shards, which run on no dispatch and no tag",
    ),
];

/// The cells of each matrix job on the full set (`wasm32 (combined)` is a step of `checks`; the
/// six other wasm32 slices are features.yml's).
const FULL_MATRIX: &[(&str, usize)] = &[("test", 6)];

fn read(path: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    // A Windows checkout converts the workflows to CRLF; the parser reads `\n` lines.
    let text = fs::read_to_string(root.join(path))
        .unwrap_or_else(|e| panic!("read {path}: {e}"))
        .replace("\r\n", "\n");
    // A text `grown::growing` put in the file's place on this thread is read for it (#909);
    // an action's commit id and version are the workflow's alone (`support/action_pins.rs`).
    action_pins::masked(&grown::or_grown(path, text))
}

/// The event a run is judged for.
struct Event {
    name: &'static str,
    base_ref: &'static str,
    git_ref: &'static str,
}

const fn pull_request(line: &'static str) -> Event {
    Event {
        name: "pull_request",
        base_ref: line,
        git_ref: "refs/pull/1/merge",
    }
}

/// A group of main's merge queue, on the branch the queue builds it on. A group is a run of
/// this repository's own branch, never a pull request's: `github.base_ref` is set for a
/// `pull_request` or `pull_request_target` run alone (GitHub's contexts page, "github context",
/// `github.base_ref`), and the group's base is read from the event (`merge_group.base_ref`,
/// `merge_group.base_sha`), which no job's condition reads.
const fn merge_group() -> Event {
    Event {
        name: "merge_group",
        base_ref: "",
        git_ref: "refs/heads/gh-readonly-queue/main/pr-1-0000000000000000000000000000000000000001",
    }
}

/// A push to `line`; `main` is the only line ci.yml's `push` trigger names.
fn push(line: &'static str) -> Event {
    assert_eq!(line, "main", "ci.yml runs on a push to main alone");
    Event {
        name: "push",
        base_ref: "",
        git_ref: "refs/heads/main",
    }
}

/// The scheduled run: GitHub runs it on the default branch's tip.
const fn schedule() -> Event {
    Event {
        name: "schedule",
        base_ref: "",
        git_ref: "refs/heads/main",
    }
}

/// A job as the parser reads it.
#[derive(Default)]
struct Job {
    id: String,
    name: Option<String>,
    condition: Option<String>,
    needs: Vec<String>,
    /// `None`: no matrix; `Some(Err(why))`: a matrix this parser cannot read.
    matrix: Option<Result<Vec<(String, String)>, String>>,
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn jobs(ci: &str) -> Vec<Job> {
    let mut out: Vec<Job> = Vec::new();
    let mut lines = ci.lines().skip_while(|l| *l != "jobs:").skip(1).peekable();
    let mut in_matrix = false;
    while let Some(line) = lines.next() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let depth = indent(line);
        if depth == 0 {
            break;
        }
        let text = line.trim();
        if depth == 2 {
            let id = text
                .strip_suffix(':')
                .unwrap_or_else(|| panic!("a job header: {line}"));
            out.push(Job {
                id: id.to_string(),
                ..Job::default()
            });
            in_matrix = false;
            continue;
        }
        let job = out.last_mut().expect("a line under a job");
        if depth == 4 {
            in_matrix = false;
            if let Some(name) = text.strip_prefix("name: ") {
                job.name = Some(name.to_string());
            } else if let Some(value) = text.strip_prefix("if: ") {
                let mut condition = value.to_string();
                if value == ">-" || value == ">" || value == "|" {
                    condition.clear();
                    while let Some(next) = lines.peek() {
                        if !next.trim().is_empty() && indent(next) <= 4 {
                            break;
                        }
                        condition.push(' ');
                        condition.push_str(next.trim());
                        lines.next();
                    }
                }
                job.condition = Some(condition.trim().to_string());
            } else if let Some(value) = text.strip_prefix("needs: ") {
                job.needs = value
                    .trim_matches(|c| c == '[' || c == ']')
                    .split(',')
                    .map(|n| n.trim().to_string())
                    .filter(|n| !n.is_empty())
                    .collect();
            }
        } else if depth == 6 && text.starts_with("matrix:") {
            let inline = text.trim_start_matches("matrix:").trim();
            if inline.is_empty() {
                job.matrix = Some(Ok(Vec::new()));
                in_matrix = true;
            } else {
                job.matrix = Some(Err(format!("a matrix written as one expression: {inline}")));
            }
        } else if depth <= 6 {
            in_matrix = false;
        } else if depth == 8 && in_matrix {
            if let Some(Ok(keys)) = job.matrix.as_mut() {
                let (key, value) = text.split_once(':').expect("a matrix key");
                if key == "include" || key == "exclude" {
                    job.matrix = Some(Err(format!("a matrix with `{key}:` (write it as lists)")));
                } else {
                    keys.push((key.to_string(), value.trim().to_string()));
                }
            }
        }
    }
    out
}

/// A value of an expression in three states: known, or unknown.
#[derive(Clone, Debug, PartialEq)]
enum Value {
    Null,
    Bool(bool),
    Str(String),
    Unknown,
}

impl Value {
    fn truthy(&self) -> Option<bool> {
        match self {
            Self::Null => Some(false),
            Self::Bool(b) => Some(*b),
            Self::Str(s) => Some(!s.is_empty()),
            Self::Unknown => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Open,
    Close,
    And,
    Or,
    Not,
    Eq,
    Ne,
    Comma,
    Str(String),
    Word(String),
}

fn tokens(text: &str) -> Vec<Token> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        let next = chars.get(i + 1).copied();
        match (c, next) {
            (' ', _) => i += 1,
            ('(', _) => (out.push(Token::Open), i += 1).1,
            (')', _) => (out.push(Token::Close), i += 1).1,
            (',', _) => (out.push(Token::Comma), i += 1).1,
            ('&', Some('&')) => (out.push(Token::And), i += 2).1,
            ('|', Some('|')) => (out.push(Token::Or), i += 2).1,
            ('=', Some('=')) => (out.push(Token::Eq), i += 2).1,
            ('!', Some('=')) => (out.push(Token::Ne), i += 2).1,
            ('!', _) => (out.push(Token::Not), i += 1).1,
            ('\'', _) => {
                let end = (i + 1..chars.len())
                    .find(|&j| chars.get(j) == Some(&'\''))
                    .unwrap_or_else(|| panic!("an unclosed string in {text}"));
                out.push(Token::Str(chars[i + 1..end].iter().collect()));
                i = end + 1;
            }
            _ => {
                let end = (i..chars.len())
                    .find(|&j| !matches!(chars.get(j), Some(c) if c.is_alphanumeric() || "._-".contains(*c)))
                    .unwrap_or(chars.len());
                assert!(
                    end > i,
                    "an expression character this parser does not read: {c:?} in {text}"
                );
                out.push(Token::Word(chars[i..end].iter().collect()));
                i = end;
            }
        }
    }
    out
}

/// A recursive-descent reader: `or := and ('||' and)*`, `and := unary ('&&' unary)*`,
/// `unary := '!' unary | cmp`, `cmp := atom (('=='|'!=') atom)?`.
struct Reader<'a> {
    tokens: Vec<Token>,
    at: usize,
    event: &'a Event,
}

impl Reader<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn take(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.at).cloned();
        self.at += 1;
        token
    }

    fn or(&mut self) -> Value {
        let mut left = self.and();
        while self.peek() == Some(&Token::Or) {
            self.take();
            let right = self.and();
            left = match left.truthy() {
                Some(true) => left,
                Some(false) => right,
                None if right.truthy() == Some(true) => right,
                None => Value::Unknown,
            };
        }
        left
    }

    fn and(&mut self) -> Value {
        let mut left = self.unary();
        while self.peek() == Some(&Token::And) {
            self.take();
            let right = self.unary();
            left = match left.truthy() {
                Some(false) => left,
                Some(true) => right,
                None if right.truthy() == Some(false) => Value::Bool(false),
                None => Value::Unknown,
            };
        }
        left
    }

    fn unary(&mut self) -> Value {
        if self.peek() == Some(&Token::Not) {
            self.take();
            return match self.unary().truthy() {
                Some(b) => Value::Bool(!b),
                None => Value::Unknown,
            };
        }
        let left = self.atom();
        let negate = match self.peek() {
            Some(Token::Eq) => false,
            Some(Token::Ne) => true,
            _ => return left,
        };
        self.take();
        let right = self.atom();
        let equal = match (&left, &right) {
            (Value::Unknown, _) | (_, Value::Unknown) => return Value::Unknown,
            // GitHub compares strings ignoring case
            (Value::Str(a), Value::Str(b)) => a.eq_ignore_ascii_case(b),
            (a, b) => a == b,
        };
        Value::Bool(equal != negate)
    }

    fn atom(&mut self) -> Value {
        match self.take() {
            Some(Token::Open) => {
                let value = self.or();
                assert_eq!(self.take(), Some(Token::Close), "an unclosed parenthesis");
                value
            }
            Some(Token::Str(s)) => Value::Str(s),
            Some(Token::Word(word)) if self.peek() == Some(&Token::Open) => {
                self.take();
                let mut arguments = Vec::new();
                while self.peek() != Some(&Token::Close) {
                    arguments.push(self.or());
                    if self.peek() == Some(&Token::Comma) {
                        self.take();
                    }
                }
                self.take();
                match (word.as_str(), arguments.as_slice()) {
                    ("always", _) => Value::Bool(true),
                    ("fromJSON", _) => arguments.into_iter().next().unwrap_or(Value::Unknown),
                    // GitHub compares strings ignoring case
                    ("startsWith", [Value::Str(text), Value::Str(prefix)]) => Value::Bool(
                        text.to_ascii_lowercase()
                            .starts_with(&prefix.to_ascii_lowercase()),
                    ),
                    _ => Value::Unknown,
                }
            }
            Some(Token::Word(word)) => match word.as_str() {
                "true" => Value::Bool(true),
                "false" => Value::Bool(false),
                "github.event_name" => Value::Str(self.event.name.to_string()),
                "github.ref" => Value::Str(self.event.git_ref.to_string()),
                "github.base_ref" => Value::Str(self.event.base_ref.to_string()),
                w if w.starts_with("inputs.") && self.event.name == "pull_request" => Value::Null,
                _ => Value::Unknown,
            },
            other => panic!("an expression this parser does not read at {other:?}"),
        }
    }
}

fn evaluate(expression: &str, event: &Event) -> Value {
    let inner = expression.trim();
    let inner = inner
        .strip_prefix("${{")
        .and_then(|e| e.strip_suffix("}}"))
        .unwrap_or(inner);
    let mut reader = Reader {
        tokens: tokens(inner),
        at: 0,
        event,
    };
    let value = reader.or();
    assert!(reader.peek().is_none(), "unread tokens in {expression}");
    value
}

/// A matrix key's values: a flow list `[a, b]`, or an expression whose value is a JSON
/// list of strings. `None`: unknown for this event.
fn values(raw: &str, event: &Event) -> Option<Vec<String>> {
    let list = if raw.starts_with("${{") {
        match evaluate(raw, event) {
            Value::Str(json) => json,
            _ => return None,
        }
    } else {
        raw.to_string()
    };
    let list = list.trim().strip_prefix('[')?.strip_suffix(']')?;
    Some(
        list.split(',')
            .map(|v| v.trim().trim_matches('"').to_string())
            .filter(|v| !v.is_empty())
            .collect(),
    )
}

/// The contexts a job reports when it runs, or why they are unknown.
fn contexts(job: &Job, event: &Event) -> Result<Vec<String>, String> {
    let name = job.name.clone().unwrap_or_else(|| job.id.clone());
    let keys = match &job.matrix {
        None => return Ok(vec![name]),
        Some(Err(why)) => return Err(why.clone()),
        Some(Ok(keys)) => keys,
    };
    let mut cells: Vec<Vec<(String, String)>> = vec![Vec::new()];
    for (key, raw) in keys {
        let values =
            values(raw, event).ok_or_else(|| format!("matrix key `{key}` unknown: {raw}"))?;
        cells = cells
            .into_iter()
            .flat_map(|cell| {
                values.iter().map(move |v| {
                    let mut cell = cell.clone();
                    cell.push((key.clone(), v.clone()));
                    cell
                })
            })
            .collect();
    }
    Ok(cells
        .into_iter()
        .map(|cell| {
            let mut named = name.clone();
            let mut substituted = false;
            for (key, value) in &cell {
                let site = format!("${{{{ matrix.{key} }}}}");
                substituted |= named.contains(&site);
                named = named.replace(&site, value);
            }
            if substituted || cell.is_empty() {
                named
            } else {
                let joined: Vec<&str> = cell.iter().map(|(_, v)| v.as_str()).collect();
                format!("{named} ({})", joined.join(", "))
            }
        })
        .collect())
}

/// Whether each job runs for the event: its needs ran (unless a status function
/// waives them) and its condition holds. `None`: unknown.
fn runs(all: &[Job], event: &Event) -> BTreeMap<String, Option<bool>> {
    let mut out: BTreeMap<String, Option<bool>> = BTreeMap::new();
    for job in all {
        let condition = job
            .condition
            .as_deref()
            .map(|c| evaluate(c, event).truthy());
        let waives = job
            .condition
            .as_deref()
            .is_some_and(|c| c.contains("always()"));
        let needs = if waives {
            Some(true)
        } else {
            let ran: Vec<Option<bool>> = job
                .needs
                .iter()
                .map(|n| out.get(n).copied().flatten())
                .collect();
            if ran.contains(&Some(false)) {
                Some(false)
            } else if ran.iter().all(|r| *r == Some(true)) {
                Some(true)
            } else {
                None
            }
        };
        let verdict = match (needs, condition.unwrap_or(Some(true))) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        };
        out.insert(job.id.clone(), verdict);
    }
    out
}

/// The refusals of the exact-set rule on a pull request into `line`.
/// [`BESIDE_THE_SET`]'s jobs must run beside the set.
fn pr_refusals(ci: &str, line: &'static str, required: &[&str]) -> Vec<String> {
    let label = format!("a pull request into {line}");
    let beside: Vec<&str> = BESIDE_THE_SET.iter().map(|(id, _)| *id).collect();
    exact_refusals(
        ci,
        &pull_request(line),
        line,
        &label,
        required,
        &[],
        &(BESIDE, beside.as_slice()),
    )
}

/// The refusals of the exact-set rule on a push to `line`: its required set less
/// [`PULL_REQUEST_ONLY`], which must not run, plus the [`PUSH_SEEDS`], which must.
fn push_refusals(ci: &str, line: &'static str, required: &[&str]) -> Vec<String> {
    let label = format!("a push to {line}");
    let absent: Vec<&str> = PULL_REQUEST_ONLY.iter().map(|(c, _)| *c).collect();
    let seeds: Vec<&str> = PUSH_SEEDS.iter().map(|(id, _)| *id).collect();
    exact_refusals(
        ci,
        &push(line),
        line,
        &label,
        required,
        &absent,
        &(SEED, seeds.as_slice()),
    )
}

/// The refusals of the exact-set rule on the scheduled run: main's required set less
/// [`PULL_REQUEST_ONLY`] and [`SCHEDULE_ABSENT`], which must not run, plus the [`PUSH_SEEDS`],
/// which must.
fn schedule_refusals(ci: &str) -> Vec<String> {
    let absent: Vec<&str> = PULL_REQUEST_ONLY
        .iter()
        .chain(SCHEDULE_ABSENT)
        .map(|(c, _)| *c)
        .collect();
    let seeds: Vec<&str> = PUSH_SEEDS.iter().map(|(id, _)| *id).collect();
    exact_refusals(
        ci,
        &schedule(),
        "main",
        "a scheduled run",
        REQUIRED_ON_MAIN,
        &absent,
        &(SEED, seeds.as_slice()),
    )
}

/// The refusals of the exact-set rule on a group of main's merge queue: every check `ci.yml`
/// reports for main is reported on the group (the queue waits for each and merges nothing while
/// one is silent), and nothing else runs; `semver`, which a push cannot judge, judges a
/// group (its base read from the event), so no context is absent.
fn group_refusals(ci: &str, required: &[&str]) -> Vec<String> {
    let beside: Vec<&str> = BESIDE_THE_SET.iter().map(|(id, _)| *id).collect();
    exact_refusals(
        ci,
        &merge_group(),
        "main",
        "a group of main's merge queue",
        required,
        &[],
        &(BESIDE, beside.as_slice()),
    )
}

/// What a job that must run beside the required set is called in a refusal: a push's seed
/// ([`PUSH_SEEDS`]) or a pull request's and a group's job beside the set ([`BESIDE_THE_SET`]).
const SEED: &str = "push seed";
const BESIDE: &str = "job beside the set";

/// The refusals of the exact-set rule for `event`: every context of `required` but
/// those of `absent` proven to run, no job proven to run `absent`'s, every job of `seeds`
/// (what a refusal calls them, and their ids) proven to run, and no other context run (the
/// jobs a deciding job needs aside).
fn exact_refusals(
    ci: &str,
    event: &Event,
    line: &str,
    label: &str,
    required: &[&str],
    absent: &[&str],
    (kind, seeds): &(&str, &[&str]),
) -> Vec<String> {
    let all = jobs(ci);
    let ran = runs(&all, event);
    let absent: BTreeSet<&str> = absent.iter().copied().collect();
    let required: BTreeSet<&str> = required
        .iter()
        .copied()
        .filter(|c| !absent.contains(c))
        .collect();
    let mut errors = Vec::new();
    let mut deciders = BTreeSet::new();
    for context in &required {
        let producers: Vec<&Job> = all
            .iter()
            .filter(|j| contexts(j, event).is_ok_and(|c| c.iter().any(|c| c == context)))
            .collect();
        if !producers
            .iter()
            .any(|j| ran.get(&j.id) == Some(&Some(true)))
        {
            errors.push(format!(
                "`{context}` is required on {line} but no job is proven to run it on {label}"
            ));
        }
        for job in producers {
            deciders.insert(job.id.clone());
        }
    }
    // the jobs a deciding job needs decide with it (a decider's own other cells do not)
    let mut helpers = BTreeSet::new();
    let mut stack: Vec<String> = deciders.iter().cloned().collect();
    while let Some(id) = stack.pop() {
        if let Some(job) = all.iter().find(|j| j.id == id) {
            for need in &job.needs {
                if !deciders.contains(need) && helpers.insert(need.clone()) {
                    stack.push(need.clone());
                }
            }
        }
    }
    for job in &all {
        if ran.get(&job.id) == Some(&Some(false)) {
            continue;
        }
        let helper = helpers.contains(&job.id) || seeds.contains(&job.id.as_str());
        match contexts(job, event) {
            Ok(names) => {
                for name in names.iter().filter(|n| !required.contains(n.as_str())) {
                    if absent.contains(name.as_str()) {
                        errors.push(format!(
                            "job `{}` may run `{name}` on {label}, which cannot judge it",
                            job.id
                        ));
                    } else if !helper {
                        errors.push(format!(
                            "job `{}` runs `{name}` on {label}, not a required context there",
                            job.id
                        ));
                    }
                }
            }
            Err(why) if !helper => errors.push(format!(
                "job `{}` may run on {label} and its contexts are unreadable ({why})",
                job.id
            )),
            Err(_) => {}
        }
    }
    // a job a deciding job needs, kept off the event, leaves the decider red or silent there
    // whatever the change: a decider that waives its needs (`always()`, the form of the one
    // context of several jobs) still runs, so it would be read as proven by its own condition
    for id in &helpers {
        if ran.get(id) == Some(&Some(false)) {
            errors.push(format!(
                "job `{id}` does not run on {label}, and a job reporting a context required there needs it"
            ));
        }
    }
    for seed in *seeds {
        if ran.get(*seed) != Some(&Some(true)) {
            errors.push(format!(
                "{kind} `{seed}` is not proven to run on {label}; delete the entry or restore the job"
            ));
        }
    }
    errors
}

/// The refusals of the full set: every job runs (or may, by a plan's output)
/// on a dispatch on a branch, on a dispatch on main and on a tag's call, save the named exceptions,
/// and the matrix jobs run every cell; an exception no run needs is stale.
fn full_refusals(ci: &str, excuses: &[(&str, &str, &str)]) -> Vec<String> {
    let all = jobs(ci);
    let mut errors = Vec::new();
    let mut ran_anyway: Vec<Option<&str>> = vec![None; excuses.len()];
    for (event, label) in [
        (
            Event {
                name: "workflow_dispatch",
                base_ref: "",
                git_ref: "refs/heads/topic",
            },
            "branch-dispatch",
        ),
        (
            Event {
                name: "workflow_dispatch",
                base_ref: "",
                git_ref: "refs/heads/main",
            },
            "main-dispatch",
        ),
        // a called workflow sees its caller's event: release.yml's, the tag's push
        (
            Event {
                name: "push",
                base_ref: "",
                git_ref: "refs/tags/v0.9.7",
            },
            "tag",
        ),
    ] {
        let ran = runs(&all, &event);
        for job in &all {
            let skipped = ran.get(&job.id) == Some(&Some(false));
            let mut pardoned = false;
            for (i, (id, l, _)) in excuses.iter().enumerate() {
                if *id == job.id && (*l == label || *l == "*") {
                    pardoned = true;
                    if !skipped && ran_anyway[i].is_none() {
                        ran_anyway[i] = Some(label);
                    }
                }
            }
            if skipped && !pardoned {
                errors.push(format!(
                    "job `{}` does not run on {} ({label})",
                    job.id, event.name
                ));
            }
            if let Some((_, cells)) = FULL_MATRIX.iter().find(|(id, _)| *id == job.id) {
                match contexts(job, &event) {
                    Ok(names) if names.len() == *cells => {}
                    other => errors.push(format!(
                        "job `{}` runs {other:?} on {} ({label}), not its {cells} cells",
                        job.id, event.name
                    )),
                }
            }
        }
    }
    errors.extend(stale_exceptions(&all, excuses, &ran_anyway));
    errors
}

/// The full-set exceptions no run needs (#347): one naming no job, or one whose
/// job runs (or may) on an event it covers (`ran_anyway`, the first such event).
fn stale_exceptions(
    all: &[Job],
    excuses: &[(&str, &str, &str)],
    ran_anyway: &[Option<&str>],
) -> Vec<String> {
    let mut errors = Vec::new();
    for ((id, l, _), ran) in excuses.iter().zip(ran_anyway) {
        if !all.iter().any(|job| job.id == *id) {
            errors.push(format!(
                "full-set exception `{id}` on {l} names no job of ci.yml; delete the entry"
            ));
        } else if let Some(label) = ran {
            errors.push(format!(
                "full-set exception `{id}` on {l}: the job runs (or may) on {label}; delete or narrow the entry"
            ));
        }
    }
    errors
}

#[test]
fn a_pull_request_into_main_runs_exactly_mains_required_set() {
    let errors = pr_refusals(&read(".github/workflows/ci.yml"), "main", REQUIRED_ON_MAIN);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn a_push_to_main_runs_exactly_mains_required_set() {
    let errors = push_refusals(&read(".github/workflows/ci.yml"), "main", REQUIRED_ON_MAIN);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// Every check `ci.yml` reports for `main` is reported by a job that runs on a group of its merge
/// queue (`REQUIRED_ON_MAIN`, the constant the pull request's and the push's pins read), and no
/// other job runs there (`sibling-judge`, the App's check `main` also requires, is no job of
/// `ci.yml`: the node oracle's judge reports it on a group, its stage R taking `merge_group` on
/// `main`): a required check silent on a group holds the queue until its timeout, since
/// "the required status check will not be reported" (GitHub's "Events that trigger workflows",
/// `merge_group`). The workflow listens for the event on `main` alone, the line whose queue it is.
#[test]
fn every_check_main_requires_reports_on_a_group_of_its_merge_queue() {
    let ci = read(".github/workflows/ci.yml");
    assert!(
        ci.contains("\n  merge_group:\n    branches: [main]\n"),
        "ci.yml does not run on a group of main's merge queue"
    );
    let errors = group_refusals(&ci, REQUIRED_ON_MAIN);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// The plants: each job that reports a check main requires, kept off a group, is refused by
/// the context's name; `semver` made a pull request's alone (its condition before the queue)
/// is refused the same way; and a job left on a group that main does not require is refused too.
#[test]
fn a_required_job_kept_off_a_group_is_refused_by_its_context() {
    let ci = read(".github/workflows/ci.yml");
    let off = |job: &str| {
        grown::in_job_by(&ci, job, |body| {
            // a condition read after the job's own, so it is the one the parser keeps
            body.replacen(
                "\n    runs-on: ",
                "\n    if: github.event_name != 'merge_group'\n    runs-on: ",
                1,
            )
        })
    };
    for (job, context) in [
        ("test", "Test Suite (ubuntu-latest, stable)"),
        ("lint", "lint"),
        ("checks-verdict", "checks"),
        ("dependents", "dependents"),
        ("semver", "semver"),
        ("tests-32-bit-affected", "tests (32-bit, affected)"),
        ("fuzz-corpus", "fuzz corpus replay"),
        ("tests-feature-sets", "tests (feature sets)"),
        ("tests-windows-affected", "tests (windows, affected)"),
    ] {
        assert_eq!(
            group_refusals(&off(job), REQUIRED_ON_MAIN),
            [format!(
                "`{context}` is required on main but no job is proven to run it on a group of main's merge queue"
            )],
            "{job}"
        );
    }
    // the two jobs the one context `checks` needs (#1773), each kept off a group
    for job in ["checks", "scripts-tests"] {
        assert_eq!(
            group_refusals(&off(job), REQUIRED_ON_MAIN),
            [format!(
                "job `{job}` does not run on a group of main's merge queue, and a job reporting a context required there needs it"
            )],
            "{job}"
        );
    }
    let pull_requests_alone = grown::in_job(
        &ci,
        "semver",
        "    if: github.event_name == 'pull_request' || github.event_name == 'merge_group'\n",
        "    if: github.event_name == 'pull_request'\n",
    );
    assert_eq!(
        group_refusals(&pull_requests_alone, REQUIRED_ON_MAIN),
        ["`semver` is required on main but no job is proven to run it on a group of main's merge queue"]
    );
    let sibling_on = grown::in_job(
        &ci,
        "sibling",
        " && github.event_name != 'merge_group' &&",
        " &&",
    );
    assert_eq!(
        group_refusals(&sibling_on, REQUIRED_ON_MAIN),
        ["job `sibling` runs `sibling` on a group of main's merge queue, not a required context there"]
    );
}

/// Every cache step is read by the rule of the commit it pins: a `Swatinem/rust-cache` step
/// pinned to a commit other than [`RUST_CACHE_PIN`] is refused (its hashing rule unread), and a
/// step of `actions/cache/save` or `actions/cache/restore` is a cache step like `actions/cache`:
/// a file its `key:` hashes outside the push paths is refused.
#[test]
fn a_cache_step_is_read_by_its_pinned_rule_and_a_save_or_restore_step_by_its_key() {
    let ci = read(".github/workflows/ci.yml");
    assert_eq!(trigger_refusals(&ci), Vec::<String>::new());
    let raw = read_unmasked(".github/workflows/ci.yml");
    assert_eq!(rust_cache_pin_refusals(&raw), Vec::<String>::new());
    assert!(
        cache_steps(&raw).iter().filter(|s| s.rust_cache).count() > 0,
        "no rust-cache step"
    );
    // a rust-cache step pinned to another commit
    let other = "Swatinem/rust-cache@0000000000000000000000000000000000000001";
    let moved = raw.replacen(
        &format!("{RUST_CACHE_PIN} # v2.9.3"),
        &format!("{other} # v2.9.4"),
        1,
    );
    assert_ne!(moved, raw, "no rust-cache step pins RUST_CACHE_PIN");
    let refused = rust_cache_pin_refusals(&moved);
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(
        refused[0].starts_with("the cache step at line ")
            && refused[0].contains(&format!("pins `{other}`, not `{RUST_CACHE_PIN}`")),
        "{refused:?}"
    );
    // a save step and a restore step whose key hashes a file outside the list
    for action in ["actions/cache/save", "actions/cache/restore"] {
        let planted = edited(
            &ci,
            "      - name: package size\n",
            &format!(
                "      - name: A planted cache step\n        uses: {action}@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0\n        with:\n          path: planted\n          key: planted-${{{{ hashFiles('deny.toml') }}}}\n\n      - name: package size\n"
            ),
        );
        let refused = trigger_refusals(&planted);
        assert_eq!(refused.len(), 1, "{action}: {refused:?}");
        assert!(
            refused[0].starts_with("ci.yml's push trigger's paths are")
                && refused[0].contains("\"deny.toml\""),
            "{action}: {refused:?}"
        );
    }
}

/// A push runs only for a change to a file the caches are keyed on, and a scheduled run on main
/// runs a push to main's set less `dependents`, seeding the caches main's pull requests restore;
/// a pull request's set is the one it had.
#[test]
fn a_push_runs_on_a_cache_key_change_alone_and_a_schedule_seeds_mains_caches() {
    let ci = read(".github/workflows/ci.yml");
    assert_eq!(trigger_refusals(&ci), Vec::<String>::new());
    assert_eq!(schedule_refusals(&ci), Vec::<String>::new());
    assert_eq!(
        pr_refusals(&ci, "main", REQUIRED_ON_MAIN),
        Vec::<String>::new()
    );
    assert_eq!(
        push_refusals(&ci, "main", REQUIRED_ON_MAIN),
        Vec::<String>::new()
    );
    // the list is the set the cache steps' keys are made of, derived from ci.yml's cache steps
    // read whole, and PUSH_PATHS is that list as ci.yml writes it
    let (keyed, unreadable) = cache_key_paths(&ci);
    assert_eq!(unreadable, Vec::<String>::new());
    // a shard's key word is read while each shard list is numbers written in ci.yml: a list a
    // plan computes, or a word of another file, could move a key that no path names
    let shard_key = "shared-key: fuzz-corpus-${{ hashFiles('.github/workflows/nightly.yml') }}-shard-${{ matrix.shard }}\n";
    assert_eq!(ci.matches(shard_key).count(), 1, "the shards' cache key");
    for (from, to) in [
        (
            "\n        shard: [1, 2, 3]\n    env:\n      # the fuzz",
            "\n        shard: ${{ fromJSON(needs.plan.outputs.shards) }}\n    env:\n      # the fuzz",
        ),
        ("\n        shard: [1, 2, 3]\n    # no debuginfo", "\n        shard: [1, two, 3]\n    # no debuginfo"),
        (shard_key, &shard_key.replace("matrix.shard", "matrix.set")),
    ] {
        assert_eq!(ci.matches(from).count(), 1, "{from}");
        let (_, unreadable) = cache_key_paths(&ci.replacen(from, to, 1));
        assert_eq!(unreadable.len(), 1, "{to}: {unreadable:?}");
        assert!(unreadable[0].contains("which this rule cannot follow to a file"), "{unreadable:?}");
    }
    // ... by the rule of the one rust-cache commit it was read at
    assert_eq!(
        rust_cache_pin_refusals(&read_unmasked(".github/workflows/ci.yml")),
        Vec::<String>::new()
    );
    let mut written: Vec<String> = PUSH_PATHS.iter().map(|p| (*p).to_string()).collect();
    written.sort_unstable();
    assert_eq!(written, keyed);
    let listed = PUSH_PATHS
        .iter()
        .map(|p| {
            if p.starts_with('*') {
                format!("      - '{p}'\n")
            } else {
                format!("      - {p}\n")
            }
        })
        .collect::<String>();
    let paths = format!("    paths:\n{listed}");
    assert!(
        ci.contains(&paths),
        "ci.yml's push paths are not PUSH_PATHS in its order"
    );

    // the trigger a push ran on before: every push to a line
    let every = edited(&ci, &paths, "");
    assert_eq!(
        trigger_refusals(&every),
        ["ci.yml's push trigger has no `paths:`: a push runs the required set its pull request already ran"]
    );
    // a cache step whose `with:` names another workspace of this tree: its files join the keys
    let workspace = edited(
        &ci,
        "          shared-key: test-suite\n",
        "          shared-key: test-suite\n          workspaces: tools/bench-compare\n",
    );
    let refused = trigger_refusals(&workspace);
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(
        refused[0].starts_with("ci.yml's push trigger's paths are")
            && refused[0].contains("\"tools/bench-compare/Cargo.toml\""),
        "{refused:?}"
    );
    // ... in a block value, beside the root
    let block_value = edited(
        &ci,
        "          shared-key: checks\n",
        "          shared-key: checks\n          workspaces: |\n            .\n            tools/ratchet -> target\n",
    );
    let refused = trigger_refusals(&block_value);
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(
        refused[0].contains("\"tools/ratchet/Cargo.toml\""),
        "{refused:?}"
    );
    // ... a workspace that is neither this tree's nor a row of OUTSIDE_WORKSPACES
    let elsewhere = trigger_refusals(&edited(
        &ci,
        "          shared-key: lint\n",
        "          shared-key: lint\n          workspaces: vendor/other\n",
    ));
    assert!(
        elsewhere
            .iter()
            .any(|e| e.contains("names the workspace `vendor/other`, neither")),
        "{elsewhere:?}"
    );
    // a cache step whose key hashes a file outside the list
    let hashed = edited(
        &ci,
        "          shared-key: checks\n",
        "          shared-key: checks\n          key: ${{ hashFiles('deny.toml') }}\n",
    );
    let refused = trigger_refusals(&hashed);
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(refused[0].contains("\"deny.toml\""), "{refused:?}");
    // ... the semver tool's key the same
    let tool = ci.replacen(
        "          key: semver-checks-0.51.0-rust-1.95.0-${{ runner.os }}-${{ runner.arch }}\n",
        "          key: semver-checks-0.51.0-${{ hashFiles('rust-toolchain.toml', 'deny.toml') }}\n",
        1,
    );
    let refused = trigger_refusals(&tool);
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(refused[0].contains("\"deny.toml\""), "{refused:?}");
    // a key this rule cannot follow to a file
    let unread = trigger_refusals(&edited(
        &ci,
        "          shared-key: lint\n",
        "          shared-key: lint\n          key: ${{ steps.plan.outputs.digest }}\n",
    ));
    assert!(
        unread
            .iter()
            .any(|e| e.contains("reads `steps.plan.outputs.digest`")),
        "{unread:?}"
    );
    // a key's file dropped from the list
    let short = edited(&ci, "      - Cargo.lock\n", "");
    assert_eq!(trigger_refusals(&short).len(), 1);
    // no schedule
    let unscheduled = edited(
        &ci,
        "  schedule:\n    - cron: \"17 5 * * *\"\n    - cron: \"17 17 * * *\"\n",
        "",
    );
    assert_eq!(
        trigger_refusals(&unscheduled),
        ["ci.yml's schedule is [], not [\"17 5 * * *\", \"17 17 * * *\"]"]
    );
    // the dependents on a scheduled run
    let dependents = ci.replace(" && github.event_name != 'schedule')", ")");
    assert_eq!(
        schedule_refusals(&dependents),
        [
            "job `dependents-plan` may run on a scheduled run and its contexts are unreadable (a matrix written as one expression: ${{ steps.plan.outputs.matrix }})",
            "job `dependent-check` may run on a scheduled run and its contexts are unreadable (a matrix written as one expression: ${{ fromJSON(needs.dependents-plan.outputs.matrix) }})",
            "job `dependents` may run `dependents` on a scheduled run, which cannot judge it",
        ]
    );
    // the seed off the scheduled run
    let seed = edited(
        &ci,
        "    if: (github.event_name == 'push' || github.event_name == 'schedule') && startsWith(github.ref, 'refs/heads/')\n    runs-on",
        "    if: github.event_name == 'push' && startsWith(github.ref, 'refs/heads/')\n    runs-on",
    );
    assert_eq!(
        schedule_refusals(&seed),
        ["push seed `semver-tool-seed` is not proven to run on a scheduled run; delete the entry or restore the job"]
    );
}

#[test]
fn documentation_is_a_pr_and_push_gate_with_warnings_denied() {
    let ci = read(".github/workflows/ci.yml");
    assert!(ci.contains("  pull_request:\n    branches: [main]\n"));
    assert!(ci.contains("  push:\n    branches: [main]\n"));
    // a step of `checks`, its warnings denied
    let checks = ci
        .split("\n  checks:\n")
        .nth(1)
        .expect("a `checks` job")
        .split("\n  sibling:\n")
        .next()
        .unwrap_or_default();
    assert!(checks.contains(
        "      - name: Documentation\n        id: docs\n        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n        env:\n          RUSTDOCFLAGS: -Dwarnings\n"
    ));
    assert!(checks.contains("          cargo doc --no-deps --all-features\n"));
    assert!(REQUIRED_ON_MAIN.contains(&"checks"));
    assert_eq!(
        pr_refusals(&ci, "main", REQUIRED_ON_MAIN),
        <[String; 0]>::default()
    );
    assert_eq!(
        push_refusals(&ci, "main", REQUIRED_ON_MAIN),
        <[String; 0]>::default()
    );
    assert!(
        !read(".github/workflows/docs.yml").contains("cargo doc"),
        "release.yml already runs Documentation through ci.yml"
    );
}

#[test]
fn benchmark_comparisons_skip_tags_and_allow_branch_dispatches_and_pr_callers() {
    // A dispatch's `bench_build_only` (#1247) is read at a value: `Some(false)` a dispatch that
    // sets nothing (the declared default, pinned by `arch_bench_ab_1107.rs`), `Some(true)` the
    // weekly run's; `None` reads the text as it is (a tag's call and a pull request carry no
    // dispatch input). The build and the scoreboard run on every row, a build-only one included.
    let text = read(".github/workflows/bench.yml");
    assert!(text.contains("inputs.bench_build_only"));
    for (event, build_only, expected) in [
        (
            Event {
                name: "push",
                base_ref: "",
                git_ref: "refs/tags/v0.9.0-beta.4",
            },
            None,
            false,
        ),
        (
            Event {
                name: "workflow_dispatch",
                base_ref: "",
                git_ref: "refs/tags/v0.9.0-beta.4",
            },
            Some(false),
            false,
        ),
        (
            Event {
                name: "workflow_dispatch",
                base_ref: "",
                git_ref: "refs/heads/beta",
            },
            Some(false),
            true,
        ),
        (
            Event {
                name: "workflow_dispatch",
                base_ref: "",
                git_ref: "refs/heads/main",
            },
            Some(false),
            true,
        ),
        (
            Event {
                name: "workflow_dispatch",
                base_ref: "",
                git_ref: "refs/heads/main",
            },
            Some(true),
            false,
        ),
        (pull_request("beta"), None, true),
        (pull_request("main"), None, true),
    ] {
        let all = jobs(&match build_only {
            Some(set) => text.replace("inputs.bench_build_only", &set.to_string()),
            None => text.clone(),
        });
        let ran = runs(&all, &event);
        assert_eq!(
            ran.get("benchmarks"),
            Some(&Some(expected)),
            "benchmark comparisons on {} at {}",
            event.name,
            event.git_ref
        );
        assert_eq!(ran.get("benchmarks-build"), Some(&Some(true)));
        assert_eq!(ran.get("scoreboard"), Some(&Some(true)));
    }
}

#[test]
fn a_dispatch_and_a_tags_call_run_every_job_and_the_whole_matrix() {
    let errors = full_refusals(&read(".github/workflows/ci.yml"), NOT_ON_THE_FULL_SET);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    for (id, line, reason) in NOT_ON_THE_FULL_SET {
        assert!(!reason.is_empty(), "{id} on {line} names no reason");
    }
    for (context, reason) in PULL_REQUEST_ONLY {
        assert!(!reason.is_empty(), "{context} names no reason");
    }
    for (id, reason) in PUSH_SEEDS.iter().chain(BESIDE_THE_SET) {
        assert!(!reason.is_empty(), "{id} names no reason");
    }
}

/// Each job beside the set, kept off a pull request or off a group of the merge queue, is
/// refused by its id; and each reports no context main requires.
#[test]
fn a_job_beside_the_set_kept_off_a_pull_request_or_a_group_is_refused() {
    let ci = read(".github/workflows/ci.yml");
    let both = "github.event_name == 'pull_request' || github.event_name == 'merge_group' || ";
    for (id, _) in BESIDE_THE_SET {
        let off_groups = grown::in_job(&ci, id, both, "github.event_name == 'pull_request' || ");
        let refused = format!(
            "job beside the set `{id}` is not proven to run on a group of main's merge queue; delete the entry or restore the job"
        );
        assert!(
            group_refusals(&off_groups, REQUIRED_ON_MAIN).contains(&refused),
            "{id}"
        );
        let off_pulls = grown::in_job(&ci, id, both, "github.event_name == 'merge_group' || ");
        let refused = format!(
            "job beside the set `{id}` is not proven to run on a pull request into main; delete the entry or restore the job"
        );
        assert!(
            pr_refusals(&off_pulls, "main", REQUIRED_ON_MAIN).contains(&refused),
            "{id}"
        );
        let job = jobs(&ci)
            .into_iter()
            .find(|j| j.id == *id)
            .expect("the job");
        let names = contexts(&job, &pull_request("main")).expect("its contexts");
        assert!(
            names
                .iter()
                .all(|n| !REQUIRED_ON_MAIN.contains(&n.as_str())),
            "{id} reports {names:?}"
        );
    }
}

/// A job of [`REACH_JOBS`] that may pass on a failure judges nothing: none carries
/// `continue-on-error`, at the job or at a step.
fn soft_refusals(ci: &str) -> Vec<String> {
    REACH_JOBS
        .iter()
        .filter(|id| job_text(ci, id).is_some_and(|job| job.contains("continue-on-error")))
        .map(|id| format!("job `{id}` carries continue-on-error"))
        .collect()
}

#[test]
fn no_job_that_judges_what_a_change_reaches_passes_on_a_failure() {
    let ci = read(".github/workflows/ci.yml");
    assert_eq!(soft_refusals(&ci), Vec::<String>::new());
    for id in REACH_JOBS {
        let soft = ci.replacen(
            &format!("\n  {id}:\n"),
            &format!("\n  {id}:\n    continue-on-error: true\n"),
            1,
        );
        assert_eq!(
            soft_refusals(&soft),
            [format!("job `{id}` carries continue-on-error")]
        );
    }
    let step = ci.replacen(
        "      - name: Replay the corpus of each reached target\n",
        "      - name: Replay the corpus of each reached target\n        continue-on-error: true\n",
        1,
    );
    assert_eq!(
        soft_refusals(&step),
        ["job `fuzz-corpus-shards` carries continue-on-error"]
    );
}

/// The step of `fuzz-corpus-shards` that answers which targets of its shard a change reaches,
/// whole: its outputs are what every step after it is conditioned on, so a line added to it
/// could say that nothing is reached, and its `--shards` is the count of the shards' matrix
/// ([`sharded_check::STRATEGY`]).
const FUZZ_PLAN_STEP: &str = r#"      - name: Plan the fuzz targets the change reaches
        id: plan
        shell: bash
        env:
          EVENT: ${{ github.event_name }}
          GROUP_BASE: ${{ github.event.merge_group.base_sha }}
          GROUP_HEAD: ${{ github.event.merge_group.head_sha }}
          SHARD: ${{ matrix.shard }}
        run: |
          set -euo pipefail
          every=()
          if [ "$EVENT" = merge_group ]; then
            git fetch --quiet --no-tags --depth=1 origin "$GROUP_BASE"
            base="$GROUP_BASE"
            head="$GROUP_HEAD"
          else
            base="$(git rev-parse HEAD^1)"
            head="$(git rev-parse HEAD)"
            if [ "$EVENT" != pull_request ]; then every=(--every); fi
          fi
          echo "reach=$RUNNER_TEMP/fuzz-reach.json" >> "$GITHUB_OUTPUT"
          python3 -B .github/scripts/speed_guards.py reach --base "$base" --head "$head" \
            --output "$RUNNER_TEMP/fuzz-reach.json" "${every[@]}" --shard "$SHARD" --shards 3 | tee -a "$GITHUB_OUTPUT"
"#;

/// The corpus replay as a sharded required check: three shards, one context, held by the one
/// helper the 32-bit run is held by ([`sharded_check::sharded_check_refusals`]).
const FUZZ_SHARDED: sharded_check::ShardedCheck = sharded_check::ShardedCheck {
    shards: "fuzz-corpus-shards",
    gate: "fuzz-corpus",
    context: "fuzz corpus replay",
    run: "corpus replay",
};

/// The Windows run as a sharded check (#1772): three shards, one context, held by the helper the
/// 32-bit run and the corpus replay are held by.
const WINDOWS_SHARDED: sharded_check::ShardedCheck = sharded_check::ShardedCheck {
    shards: "tests-windows-shards",
    gate: "tests-windows-affected",
    context: "tests (windows, affected)",
    run: "Windows run",
};

/// The refusals of the Windows run: [`sharded_check::sharded_check_refusals`], and in its shards'
/// job the plan needed, nothing that absorbs a failure, the tests run whole by their third, and
/// every step but `Nothing to run` taken only when the plan reached a target, so the plan's empty
/// answer ends each shard, and the one context, green.
fn windows_refusals(ci: &str) -> Vec<String> {
    let mut errors = sharded_check::sharded_check_refusals(ci, &WINDOWS_SHARDED);
    let Some(shards) = sharded_check::job(ci, "tests-windows-shards") else {
        return errors;
    };
    if !shards.contains("\n    needs: [tests-windows-plan]\n") {
        errors.push("the job `tests-windows-shards` does not need its plan".to_owned());
    }
    for word in [
        "continue-on-error",
        "set +e",
        "|| true",
        "|| :",
        "--skip",
        "--ignored",
    ] {
        if shards.contains(word) {
            errors.push(format!("the job `tests-windows-shards` carries `{word}`"));
        }
    }
    if !shards.contains("          set -euo pipefail\n          # shellcheck disable=SC2086 # the `--lib`, `--tests` and `--test <name>` words split on purpose\n          cargo nextest run --features \"full,http,websocket\" $TARGETS --partition \"hash:$SHARD/3\" --no-fail-fast --cargo-verbose\n") {
        errors.push("the job `tests-windows-shards` does not run its third of the reached tests whole".to_owned());
    }
    let reached = "        if: needs.tests-windows-plan.outputs.run == 'true'";
    for step in shards.split("\n      - ").skip(1) {
        let first = step.lines().next().unwrap_or_default();
        let condition = step.lines().find(|l| l.trim_start().starts_with("if:"));
        let held = if first == "name: Nothing to run" {
            condition == Some("        if: needs.tests-windows-plan.outputs.run != 'true'")
        } else {
            condition.is_some_and(|c| c.starts_with(reached))
        };
        if !held {
            errors.push(format!(
                "the step `{first}` of `tests-windows-shards` is not taken by the plan's answer"
            ));
        }
    }
    errors
}

#[test]
fn the_windows_run_is_green_only_when_every_shard_is_1772() {
    let ci = read(".github/workflows/ci.yml");
    assert_eq!(windows_refusals(&ci), Vec::<String>::new());
    // a shard that never runs or is never read, each planted by the helper the 32-bit run's and
    // the corpus replay's tests plant them by: a shard dropped, one excluded, the gate needing
    // another job, passing on a red or skipped shard
    let faults = sharded_check::planted_faults(&ci, &WINDOWS_SHARDED);
    assert!(faults.len() >= 20, "{}", faults.len());
    for (what, faulty, refusal) in faults {
        assert_eq!(windows_refusals(&faulty), [refusal], "{what}");
    }
    let shards = sharded_check::job(&ci, "tests-windows-shards").expect("the shards' job");
    let planted = |from: &str, to: &str| {
        assert_eq!(shards.matches(from).count(), 1, "{from}");
        windows_refusals(&ci.replacen(shards, &shards.replacen(from, to, 1), 1))
    };
    let run = "--no-fail-fast --cargo-verbose\n";
    assert_eq!(
        planted(run, "--no-fail-fast --cargo-verbose || true\n"),
        [
            "the job `tests-windows-shards` carries `|| true`",
            "the job `tests-windows-shards` does not run its third of the reached tests whole"
        ]
    );
    assert_eq!(
        planted(
            "    timeout-minutes: 60\n",
            "    timeout-minutes: 60\n    continue-on-error: true\n"
        ),
        ["the job `tests-windows-shards` carries `continue-on-error`"]
    );
    assert_eq!(
        planted("    needs: [tests-windows-plan]\n", "    needs: []\n"),
        ["the job `tests-windows-shards` does not need its plan"]
    );
    assert_eq!(
        planted(
            "      - name: Nothing to run\n        if: needs.tests-windows-plan.outputs.run != 'true'\n",
            "      - name: Nothing to run\n        if: needs.tests-windows-plan.outputs.run == 'false'\n"
        ),
        ["the step `name: Nothing to run` of `tests-windows-shards` is not taken by the plan's answer"]
    );
    assert_eq!(
        planted(
            "      - name: Run the reached tests on Windows\n        if: needs.tests-windows-plan.outputs.run == 'true'\n",
            "      - name: Run the reached tests on Windows\n        if: false\n"
        ),
        ["the step `name: Run the reached tests on Windows` of `tests-windows-shards` is not taken by the plan's answer"]
    );
}

/// The plan step of each job that answers whether a required context's run reaches a target,
/// whole, as [`FUZZ_PLAN_STEP`] holds the corpus replay's: its `run` output is what every step
/// after it (and, for the Windows run, every shard) is taken on, so a line added to it (an
/// `exit 0`, a `run=false`, a `|| true`), a condition on it, or a failure let through would
/// end its context green with nothing run. The three are one text but the step's name, the
/// plan's file, the reason a push plans the whole tree, and the answer it prints (`@ANSWER@`).
const REACH_PLAN_STEP: &str = r#"      - name: @NAME@
        id: reach
        shell: bash
        env:
          EVENT: ${{ github.event_name }}
          GROUP_BASE: ${{ github.event.merge_group.base_sha }}
          GROUP_HEAD: ${{ github.event.merge_group.head_sha }}
        run: |
          set -euo pipefail
          plan="$RUNNER_TEMP/@FILE@.json"
          if [ "$EVENT" = merge_group ]; then
            if git fetch --quiet --no-tags --depth=1 origin "$GROUP_BASE"; then
              GITHUB_OUTPUT='' python3 -B .github/scripts/affected_tests.py plan --range "$GROUP_BASE..$GROUP_HEAD" --output "$plan"
            else
              GITHUB_OUTPUT='' python3 -B .github/scripts/affected_tests.py plan --whole "the group's base was not fetched" --output "$plan"
            fi
          elif [ "$EVENT" = pull_request ]; then
            GITHUB_OUTPUT='' python3 -B .github/scripts/affected_tests.py plan --range HEAD^1..HEAD --output "$plan"
          else
            GITHUB_OUTPUT='' python3 -B .github/scripts/affected_tests.py plan --whole "a $EVENT run on main: @WHOLE@, and the cache saved" --output "$plan"
          fi
          python3 -B - "$plan" >> "$GITHUB_OUTPUT" <<'PLAN'
          import json, sys
          plan = json.load(open(sys.argv[1], encoding="utf-8"))
@ANSWER@          PLAN
"#;

/// The answer of the 32-bit run's and the Windows run's plans: the targets' words and whether
/// there are any.
const TARGETS_ANSWER: &str = r#"          if plan["everything"]:
              words = ["--lib", "--tests"]
          else:
              words = (["--lib"] if plan["lib"] else []) + [w for b in plan["integration"] for w in ("--test", b)]
          print(f"run={'true' if words else 'false'}")
          print("targets=" + " ".join(words))
"#;

/// Each job of a plan [`REACH_PLAN_STEP`] holds: (job, step's name, plan's file, why a push plans
/// the whole tree, the answer).
const REACH_PLANS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "tests-32-bit-shards",
        "Plan the targets the change reaches on 32 bits",
        "affected-32",
        "the whole suite",
        TARGETS_ANSWER,
    ),
    (
        "tests-feature-sets",
        "Plan whether the change reaches a target",
        "affected-feature-sets",
        "every slice",
        "          print(f\"run={'true' if plan['build'] else 'false'}\")\n",
    ),
    (
        "tests-windows-plan",
        "Plan the targets the change reaches on Windows",
        "affected-windows",
        "the whole suite",
        TARGETS_ANSWER,
    ),
];

/// The outputs of `tests-windows-plan`, the plan's own: the shards are taken on them.
const WINDOWS_PLAN_OUTPUTS: &str = "\n    outputs:\n      run: ${{ steps.reach.outputs.run }}\n      targets: ${{ steps.reach.outputs.targets }}\n    steps:\n";

/// The refusals of the plans of [`REACH_PLANS`]: each job holds one step of its name, and it is
/// its pinned text byte for byte; the Windows plan's job passes the step's outputs on as they are.
fn reach_plan_refusals(ci: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for (id, name, file, whole, answer) in REACH_PLANS {
        let pin = REACH_PLAN_STEP
            .replace("@NAME@", name)
            .replace("@FILE@", file)
            .replace("@WHOLE@", whole)
            .replace("@ANSWER@", answer);
        let open = format!("      - name: {name}\n");
        let steps: Vec<String> = job_text(ci, id)
            .map(job_steps)
            .unwrap_or_default()
            .into_iter()
            .filter(|s| s.starts_with(&open))
            .collect();
        if steps != [pin] {
            errors.push(format!("the plan of `{id}` is not its pinned text"));
        }
    }
    if !job_text(ci, "tests-windows-plan").is_some_and(|job| job.contains(WINDOWS_PLAN_OUTPUTS)) {
        errors.push("the job `tests-windows-plan` does not pass its plan's answer on".to_owned());
    }
    errors
}

/// The ways a plan could end its required context green with nothing run, each planted in each
/// job and refused: its answer written `false`, an `exit 0` before the work, a failure let
/// through at the step or at a command, the step skipped, and the Windows plan's answer not
/// passed on to its shards.
#[test]
fn a_plan_that_answers_nothing_reached_by_a_planted_line_is_refused_1785() {
    let ci = read(".github/workflows/ci.yml");
    assert_eq!(reach_plan_refusals(&ci), Vec::<String>::new());
    let mut planted = 0;
    for (id, name, _, _, answer) in REACH_PLANS {
        let job = job_text(&ci, id).expect("the job");
        let refusal = format!("the plan of `{id}` is not its pinned text");
        let open = format!("      - name: {name}\n");
        let answered = answer
            .lines()
            .find(|l| l.contains("print(f\"run="))
            .expect("the answer");
        for (what, from, to) in [
            ("run=false", answered.to_owned(), "          print(\"run=false\")".to_owned()),
            (
                "an exit 0 before the work",
                "          set -euo pipefail\n          plan=".to_owned(),
                "          set -euo pipefail\n          echo run=false >> \"$GITHUB_OUTPUT\"; exit 0\n          plan=".to_owned(),
            ),
            (
                "continue-on-error",
                format!("{open}        id: reach\n"),
                format!("{open}        id: reach\n        continue-on-error: true\n"),
            ),
            (
                "|| true",
                "--range HEAD^1..HEAD --output \"$plan\"\n".to_owned(),
                "--range HEAD^1..HEAD --output \"$plan\" || true\n".to_owned(),
            ),
            (
                "the step skipped",
                format!("{open}        id: reach\n"),
                format!("{open}        if: false\n        id: reach\n"),
            ),
        ] {
            assert_eq!(job.matches(from.as_str()).count(), 1, "{id}: {what}");
            let faulty = ci.replacen(job, &job.replacen(from.as_str(), &to, 1), 1);
            assert_eq!(reach_plan_refusals(&faulty), std::slice::from_ref(&refusal), "{id}: {what}");
            planted += 1;
        }
    }
    let outputs = ci.replacen(
        "      run: ${{ steps.reach.outputs.run }}\n      targets: ${{ steps.reach.outputs.targets }}\n",
        "      run: 'false'\n      targets: ${{ steps.reach.outputs.targets }}\n",
        1,
    );
    assert_eq!(
        reach_plan_refusals(&outputs),
        ["the job `tests-windows-plan` does not pass its plan's answer on"]
    );
    assert_eq!(planted + 1, 16);
}

/// The step of `fuzz-corpus-shards` that replays the corpora, whole: every reached target is built
/// and run, the count of the targets run is held to the count reached, and the step ends
/// with a failure when a target did.
const FUZZ_REPLAY_STEP: &str = r#"      - name: Replay the corpus of each reached target
        if: steps.plan.outputs.fuzz_count != '0'
        env:
          REACH: ${{ steps.plan.outputs.reach }}
        run: |
          set -uo pipefail
          export PATH="$RUNNER_TEMP/tools/bin:$PATH"
          mkdir -p "$RUNNER_TEMP/artifacts"
          # by sanitizer and feature set, so the library is built once for each
          rows="$(python3 -B -c 'import json, sys; [print(e["target"], e["sanitizer"], e["features"]) for e in json.load(open(sys.argv[1], encoding="utf-8"))["fuzz"]]' "$REACH" < /dev/null | sort -k2,3 -k1,1)"
          red=()
          replayed=0
          while read -r target sanitizer features <&3; do
            echo "::group::$target ($sanitizer, $features)"
            mkdir -p "fuzz/corpus/$target" < /dev/null
            if cargo fuzz build -O -s "$sanitizer" --features "$features" "$target" < /dev/null \
              && cargo fuzz run -O -s "$sanitizer" --features "$features" "$target" "fuzz/corpus/$target" -- \
                -runs=0 -artifact_prefix="$RUNNER_TEMP/artifacts/" < /dev/null; then
              echo "$target: every seed of its corpus passed"
            else
              red+=("$target")
            fi
            replayed=$((replayed + 1))
            echo "::endgroup::"
          done 3<<< "$rows"
          reached="$(grep -c . <<< "$rows")"
          echo "replayed: $replayed of $reached reached targets"
          if [ "$replayed" -ne "$reached" ]; then
            echo "::error::$replayed of $reached reached targets were replayed"
            exit 1
          fi
          if [ "${#red[@]}" -ne 0 ]; then
            echo "::error::the checked-in corpus failed on: ${red[*]}"
            exit 1
          fi
"#;

/// The condition of every step of `fuzz-corpus-shards` after its plan but the last.
const FUZZ_REACHED: &str = "steps.plan.outputs.fuzz_count != '0'";

/// The steps of a job, each from its `- ` at six spaces to the next, less the comments and
/// blank lines that close it (they open the step after it).
fn job_steps(job: &str) -> Vec<String> {
    job.split("\n      - ")
        .skip(1)
        .map(|chunk| {
            let mut lines: Vec<&str> = chunk.lines().collect();
            while lines
                .last()
                .is_some_and(|l| l.trim().is_empty() || l.trim_start().starts_with('#'))
            {
                lines.pop();
            }
            format!("      - {}\n", lines.join("\n"))
        })
        .collect()
}

/// Whether a condition's text holds an `||` outside every pair of parentheses: `a && b || c`
/// is true on `c` alone, whatever `a` says.
fn or_outside_parentheses(condition: &str) -> bool {
    let mut depth = 0_usize;
    let mut last = ' ';
    for c in condition.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            '|' if last == '|' && depth == 0 => return true,
            _ => {}
        }
        last = c;
    }
    false
}

/// The refusals of the corpus replay, whose context, `fuzz corpus replay`, is one of
/// [`REQUIRED_ON_MAIN`]: a replay that cannot run or cannot fail would report that context green
/// on its own. The shards' job and the context's job are a sharded check ([`FUZZ_SHARDED`]: the
/// strategy, the events and the gate pinned by the helper both sharded checks share); the plan's step and the replay's step are [`FUZZ_PLAN_STEP`] and
/// [`FUZZ_REPLAY_STEP`] byte for byte (so no exit status is absorbed and the loop runs every
/// reached target of the shard), every step after the plan runs on the plan's count, the replay
/// on exactly [`FUZZ_REACHED`] and `Nothing to replay` on its negation, and the job sets no
/// default shell.
fn fuzz_corpus_refusals(ci: &str) -> Vec<String> {
    let mut errors = sharded_check::sharded_check_refusals(ci, &FUZZ_SHARDED);
    let Some(job) = job_text(ci, "fuzz-corpus-shards") else {
        return errors;
    };
    let steps = job_steps(job);
    let named = |name: &str| {
        let open = format!("      - name: {name}\n");
        steps.iter().filter(move |s| s.starts_with(&open))
    };
    if job.contains("\n    defaults:") {
        errors.push("job `fuzz-corpus-shards` sets a default shell".to_owned());
    }
    for (name, pin, label) in [
        (
            "Plan the fuzz targets the change reaches",
            FUZZ_PLAN_STEP,
            "FUZZ_PLAN_STEP",
        ),
        (
            "Replay the corpus of each reached target",
            FUZZ_REPLAY_STEP,
            "FUZZ_REPLAY_STEP",
        ),
    ] {
        if named(name).map(String::as_str).collect::<Vec<_>>() != [pin] {
            errors.push(format!("the step `{name}` is not {label} byte for byte"));
        }
    }
    let Some(plan) = steps
        .iter()
        .position(|s| s.contains("\n        id: plan\n"))
    else {
        errors.push("job `fuzz-corpus-shards` has no step `id: plan`".to_owned());
        return errors;
    };
    for step in steps.iter().skip(plan + 1) {
        let name = step
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("      - name: "))
            .unwrap_or("(unnamed)");
        let conditions: Vec<&str> = step
            .lines()
            .filter_map(|l| l.strip_prefix("        if: "))
            .collect();
        let held = match (name, conditions.as_slice()) {
            ("Nothing to replay", [c]) => *c == "steps.plan.outputs.fuzz_count == '0'",
            ("Replay the corpus of each reached target", [c]) => *c == FUZZ_REACHED,
            (_, [c]) => {
                *c == FUZZ_REACHED
                    || c.strip_prefix(FUZZ_REACHED).is_some_and(|rest| {
                        rest.starts_with(" && ") && !or_outside_parentheses(rest)
                    })
            }
            _ => false,
        };
        if !held {
            errors.push(format!(
                "the step `{name}` of `fuzz-corpus-shards` does not run on the plan's count"
            ));
        }
    }
    errors
}

/// The ways a red replay of the corpora could still report its required context green, each
/// planted and refused.
#[test]
fn a_fuzz_corpus_replay_that_cannot_run_or_cannot_fail_is_refused() {
    let ci = read(".github/workflows/ci.yml");
    assert_eq!(fuzz_corpus_refusals(&ci), Vec::<String>::new());
    let job = job_text(&ci, "fuzz-corpus-shards")
        .expect("the job")
        .to_owned();
    let planted = |from: &str, to: &str| {
        assert_eq!(job.matches(from).count(), 1, "{from}");
        fuzz_corpus_refusals(&ci.replacen(&job, &job.replacen(from, to, 1), 1))
    };
    let replay =
        "the step `Replay the corpus of each reached target` is not FUZZ_REPLAY_STEP byte for byte";
    let plan =
        "the step `Plan the fuzz targets the change reaches` is not FUZZ_PLAN_STEP byte for byte";
    let off = |name: &str| {
        format!("the step `{name}` of `fuzz-corpus-shards` does not run on the plan's count")
    };
    let replay_if = "      - name: Replay the corpus of each reached target\n        if: steps.plan.outputs.fuzz_count != '0'\n";
    // a condition that is never true, one that is true when nothing is reached, none at all
    for condition in [
        "        if: steps.plan.outputs.fuzz_count != 'never'\n",
        "        if: steps.plan.outputs.fuzz_count != '0' && false\n",
        "        if: steps.plan.outputs.fuzz_count == '0'\n",
        "",
    ] {
        assert_eq!(
            planted(
                replay_if,
                &format!("      - name: Replay the corpus of each reached target\n{condition}")
            ),
            [
                replay.to_owned(),
                off("Replay the corpus of each reached target")
            ],
            "{condition}"
        );
    }
    // a failure absorbed: at the step, at the command, at the exits, by the shell's options
    for (from, to) in [
        (
            replay_if,
            "      - name: Replay the corpus of each reached target\n        continue-on-error: true\n        if: steps.plan.outputs.fuzz_count != '0'\n",
        ),
        (
            "-runs=0 -artifact_prefix=\"$RUNNER_TEMP/artifacts/\" < /dev/null; then",
            "-runs=0 -artifact_prefix=\"$RUNNER_TEMP/artifacts/\" < /dev/null || true; then",
        ),
        (
            "            echo \"::error::the checked-in corpus failed on: ${red[*]}\"\n            exit 1\n",
            "            echo \"::error::the checked-in corpus failed on: ${red[*]}\"\n            exit 0\n",
        ),
        ("              red+=(\"$target\")\n", "              true\n"),
        // the loop made to run no target, and the count that would say so made to agree
        ("          done 3<<< \"$rows\"\n", "          done 3< /dev/null\n"),
        (
            "          reached=\"$(grep -c . <<< \"$rows\")\"\n",
            "          reached=\"$replayed\"\n",
        ),
        (
            "            echo \"$target: every seed of its corpus passed\"\n",
            "            echo \"$target: every seed of its corpus passed\"\n            break\n",
        ),
    ] {
        assert_eq!(planted(from, to), [replay], "{to}");
    }
    // the plan made to answer that nothing is reached
    assert_eq!(
        planted(
            "--shards 3 | tee -a \"$GITHUB_OUTPUT\"\n",
            "--shards 3 | tee -a \"$GITHUB_OUTPUT\"\n          echo \"fuzz_count=0\" >> \"$GITHUB_OUTPUT\"\n",
        ),
        [plan]
    );
    // a step the replay stands on kept from running, or run when nothing is reached
    assert_eq!(
        planted(
            "      - name: Cache the fuzz targets' build\n        if: steps.plan.outputs.fuzz_count != '0'\n",
            "      - name: Cache the fuzz targets' build\n        if: steps.plan.outputs.fuzz_count != '0' || always()\n",
        ),
        [off("Cache the fuzz targets' build")]
    );
    assert_eq!(
        planted(
            " && steps.cargo-fuzz.outputs.cache-hit != 'true'\n        env:\n",
            " && steps.cargo-fuzz.outputs.cache-hit != 'true' || (always())\n        env:\n",
        ),
        [off("Install cargo-fuzz")]
    );
    assert_eq!(
        planted(
            "        if: steps.plan.outputs.fuzz_count == '0'\n        run: echo",
            "        if: always()\n        run: echo",
        ),
        [off("Nothing to replay")]
    );
    assert_eq!(
        planted(
            "    timeout-minutes: 60\n",
            "    timeout-minutes: 60\n    defaults:\n      run:\n        shell: bash {0} || true\n",
        ),
        ["job `fuzz-corpus-shards` sets a default shell"]
    );
    // the plan's step gone: the steps after it are no longer read as conditioned on it
    assert_eq!(
        planted("        id: plan\n", ""),
        [
            plan.to_owned(),
            "job `fuzz-corpus-shards` has no step `id: plan`".to_owned()
        ]
    );
    // the plan made to deal the sets over fewer shards than run, or more: a set dealt to no
    // runner, or to a runner that never comes, is replayed by none
    for shards in ["--shards 2", "--shards 4"] {
        assert_eq!(planted("--shards 3", shards), [plan], "{shards}");
    }
    // a shard that never runs or is never read: an exclude, an include, a list a run computes,
    // a job-level `if:`, a gate that names another job, each planted by the helper the 32-bit
    // run's test plants them by
    for (what, faulty, refusal) in sharded_check::planted_faults(&ci, &FUZZ_SHARDED) {
        assert_eq!(fuzz_corpus_refusals(&faulty), [refusal], "{what}");
    }
    let not_gate = "the job `fuzz-corpus` is not the pinned gate of `fuzz-corpus-shards`";
    let gate = sharded_check::job(&ci, "fuzz-corpus").expect("the gate");
    assert_eq!(
        fuzz_corpus_refusals(&ci.replacen(
            gate,
            &gate.replacen(
                "    timeout-minutes: 5\n",
                "    timeout-minutes: 5\n    continue-on-error: true\n",
                1
            ),
            1
        )),
        [not_gate]
    );
    assert_eq!(
        fuzz_corpus_refusals(&ci.replacen("\n  fuzz-corpus:\n", "\n  fuzz-corpus-gone:\n", 1)),
        [not_gate]
    );
}

/// The measurement workflows: none starts on a push or a pull request, each runs on
/// a dispatch and on release.yml's call, and release.yml calls each.
#[test]
fn the_measurements_run_on_dispatch_and_before_a_tag_never_on_a_push() {
    let release = read(".github/workflows/release.yml");
    for file in ["bench", "msrv", "features", "machete", "docs"] {
        let text = read(&format!(".github/workflows/{file}.yml"));
        let on = text
            .split("\non:\n")
            .nth(1)
            .unwrap_or_else(|| panic!("{file}.yml: no `on:`"));
        let triggers: Vec<&str> = on
            .lines()
            .take_while(|l| l.is_empty() || l.starts_with(' '))
            .filter(|l| indent(l) == 2)
            .map(str::trim)
            .collect();
        // Both triggers are there and no other starts it but a schedule (#909: a list of
        // exactly the two failed on a workflow that gained one);
        // arch_workflow_pinned_sets_1034.rs pins each file's triggers whole.
        for trigger in ["workflow_dispatch:", "workflow_call:"] {
            assert!(
                triggers.contains(&trigger),
                "{file}.yml has no `{trigger}`: {triggers:?}"
            );
        }
        for trigger in &triggers {
            assert!(
                ["workflow_dispatch:", "workflow_call:", "schedule:"].contains(trigger),
                "{file}.yml starts on `{trigger}`, neither a dispatch, a call nor a schedule"
            );
        }
        assert!(
            release.contains(&format!(
                "uses: ./.github/workflows/{file}.yml # zizmor: ignore[self-repository] "
            )),
            "release.yml does not call {file}.yml"
        );
    }
}

/// The lines of the job `id` of a workflow: from its key at two spaces to the next key there.
fn job_text<'a>(workflow: &'a str, id: &str) -> Option<&'a str> {
    let open = workflow.find(&format!("\n  {id}:\n"))? + 1;
    let body = &workflow[open..];
    let end = body
        .match_indices("\n  ")
        .map(|(at, _)| at)
        .find(|&at| {
            body[at + 3..]
                .chars()
                .next()
                .is_some_and(|c| c != ' ' && c != '#' && c != '\n')
        })
        .unwrap_or(body.len());
    Some(&body[..end])
}

/// The number of the compiler the combined slice's ceiling was recorded under: the word after
/// `rustc ` in the `rustc` of its record in `docs/wasm-budgets.json` (#1353).
fn recorded_probe_compiler(budgets: &str) -> Result<String, String> {
    let json: serde_json::Value =
        serde_json::from_str(budgets).map_err(|e| format!("docs/wasm-budgets.json: {e}"))?;
    let rustc = json["ceilings"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|c| c["name"] == "combined")
        .and_then(|c| c["record"]["rustc"].as_str())
        .ok_or("docs/wasm-budgets.json: the combined slice's ceiling records no `rustc`")?;
    rustc
        .strip_prefix("rustc ")
        .and_then(|rest| rest.split(' ').next())
        .map(str::to_owned)
        .ok_or_else(|| format!("docs/wasm-budgets.json: `{rustc}` is no `rustc -V`"))
}

/// What holds the combined slice's probe to one compiler in `checks` (#1354): the job names
/// it by number in `PROBE_TOOLCHAIN`, that number is the compiler the combined ceiling's record
/// names, and the job installs it before the toolchain `stable`, which is installed last and so
/// stays the default of every other gate. `checks` is a context of every pull request
/// ([`REQUIRED_ON_MAIN`]), so a new stable compiler leaves an unchanged tree green, and a record
/// of the ceilings under a new compiler is red until the pin moves with it, as is a pin moved
/// alone.
fn probe_pin_refusals(ci: &str, budgets: &str) -> Vec<String> {
    let Some(job) = job_text(ci, "checks") else {
        return vec!["ci.yml: no `checks` job".to_owned()];
    };
    let mut errors = Vec::new();
    let pins: Vec<&str> = job
        .lines()
        .filter_map(|l| l.strip_prefix("      PROBE_TOOLCHAIN: "))
        .collect();
    // a step's own `env:` entry, or an assignment in a run line, sets the name again and wins
    // over the job's value, so every definition of the name in the job but the job's own is
    // refused
    let defined = job
        .lines()
        .filter(|l| {
            let t = l.trim_start();
            !t.starts_with('#')
                && (t.starts_with("PROBE_TOOLCHAIN:")
                    || t.match_indices("PROBE_TOOLCHAIN=").any(|(at, _)| {
                        !t[..at]
                            .chars()
                            .next_back()
                            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
                    }))
        })
        .count();
    if defined != pins.len() {
        errors
            .push("checks: `PROBE_TOOLCHAIN` is set somewhere other than the job's env".to_owned());
    }
    let pin = if let [one] = pins.as_slice() {
        one.trim_matches('\'')
    } else {
        errors.push(format!(
            "checks: {} `PROBE_TOOLCHAIN` entries in the job's env, not one",
            pins.len()
        ));
        ""
    };
    if !pin.is_empty()
        && !pin
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        errors.push(format!(
            "checks: `PROBE_TOOLCHAIN` is `{pin}`, no compiler's number"
        ));
    }
    match recorded_probe_compiler(budgets) {
        Ok(recorded) if !pin.is_empty() && recorded != pin => errors.push(format!(
            "checks: the probe's compiler is {pin}, the combined ceiling was recorded under {recorded}"
        )),
        Ok(_) => {}
        Err(e) => errors.push(e),
    }
    let installs: Vec<&str> = job
        .lines()
        .filter_map(|l| l.trim().strip_prefix("toolchain: "))
        .collect();
    let probe = installs
        .iter()
        .position(|t| *t == "${{ env.PROBE_TOOLCHAIN }}");
    if probe.is_none() {
        errors.push("checks: no step installs `${{ env.PROBE_TOOLCHAIN }}`".to_owned());
    }
    if installs.last() != Some(&"stable") || probe.is_some_and(|p| p + 1 == installs.len()) {
        errors.push("checks: `stable` is not the toolchain installed last".to_owned());
    }
    if !job.contains(
        "          toolchain: ${{ env.PROBE_TOOLCHAIN }}\n          targets: wasm32-unknown-unknown\n",
    ) {
        errors.push("checks: the probe's toolchain is installed without the wasm32 target".to_owned());
    }
    errors
}

#[test]
fn every_pull_request_builds_the_combined_probe_under_the_compiler_of_its_ceiling_1354() {
    assert!(REQUIRED_ON_MAIN.contains(&"checks"));
    let ci = read(".github/workflows/ci.yml");
    let budgets = read("docs/wasm-budgets.json");
    let errors = probe_pin_refusals(&ci, &budgets);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn a_probe_pin_apart_from_its_record_unnamed_or_not_the_default_is_refused_1354() {
    let ci = read(".github/workflows/ci.yml");
    let budgets = read("docs/wasm-budgets.json");
    let recorded = recorded_probe_compiler(&budgets).expect("the record's compiler");
    let pin = format!("      PROBE_TOOLCHAIN: '{recorded}'\n");
    // a record of the ceilings under a new compiler, the pin left
    // (the combined slice's ceiling is the record's first, so a first replacement reaches it)
    let first = |to: &str| {
        let out = budgets.replacen(&format!("\"rustc\": \"rustc {recorded} "), to, 1);
        assert_ne!(out, budgets);
        out
    };
    let raised = first("\"rustc\": \"rustc 1.101.0 ");
    assert_eq!(
        probe_pin_refusals(&ci, &raised),
        [format!(
            "checks: the probe's compiler is {recorded}, the combined ceiling was recorded under 1.101.0"
        )]
    );
    // the pin moved alone
    assert_eq!(
        probe_pin_refusals(&edited(&ci, &pin, "      PROBE_TOOLCHAIN: '1.101.0'\n"), &budgets),
        [format!(
            "checks: the probe's compiler is 1.101.0, the combined ceiling was recorded under {recorded}"
        )]
    );
    // a pin by channel, which a new stable moves
    assert_eq!(
        probe_pin_refusals(&edited(&ci, &pin, "      PROBE_TOOLCHAIN: stable\n"), &budgets),
        [
            "checks: `PROBE_TOOLCHAIN` is `stable`, no compiler's number".to_owned(),
            format!("checks: the probe's compiler is stable, the combined ceiling was recorded under {recorded}"),
        ]
    );
    // no pin
    assert_eq!(
        probe_pin_refusals(&edited(&ci, &pin, ""), &budgets),
        ["checks: 0 `PROBE_TOOLCHAIN` entries in the job's env, not one"]
    );
    // the pin installed after `stable`, so it becomes every gate's default
    let stable = "          toolchain: stable\n          targets: wasm32-unknown-unknown\n\n      - name: Cache the checks' builds\n";
    let probe = "          toolchain: ${{ env.PROBE_TOOLCHAIN }}\n          targets: wasm32-unknown-unknown\n";
    let swapped = edited(
        &edited(
            &ci,
            probe,
            "          toolchain: PLACEHOLDER\n          targets: wasm32-unknown-unknown\n",
        ),
        stable,
        &stable.replace("toolchain: stable", "toolchain: ${{ env.PROBE_TOOLCHAIN }}"),
    )
    .replacen("toolchain: PLACEHOLDER", "toolchain: stable", 1);
    assert_eq!(
        probe_pin_refusals(&swapped, &budgets),
        ["checks: `stable` is not the toolchain installed last"]
    );
    // the install step gone
    assert_eq!(
        probe_pin_refusals(
            &edited(
                &ci,
                probe,
                "          toolchain: stable\n          targets: wasm32-unknown-unknown\n"
            ),
            &budgets
        ),
        [
            "checks: no step installs `${{ env.PROBE_TOOLCHAIN }}`",
            "checks: the probe's toolchain is installed without the wasm32 target",
        ]
    );
    // the pin set again on the probe's step, by its own `env:` and on a run line: either wins
    // over the job's value, so the probe would build under another compiler
    let slice = "          SLICE_FEATURES: auth,wallet,transaction,overlay,socketio,wasm\n";
    assert_eq!(
        probe_pin_refusals(
            &edited(
                &ci,
                slice,
                &format!("{slice}          PROBE_TOOLCHAIN: stable\n")
            ),
            &budgets
        ),
        ["checks: `PROBE_TOOLCHAIN` is set somewhere other than the job's env"]
    );
    let run = "          RUSTUP_TOOLCHAIN=\"$PROBE_TOOLCHAIN\" python3";
    assert_eq!(
        probe_pin_refusals(
            &edited(
                &ci,
                run,
                &format!("          PROBE_TOOLCHAIN=stable\n{run}")
            ),
            &budgets
        ),
        ["checks: `PROBE_TOOLCHAIN` is set somewhere other than the job's env"]
    );
    assert_eq!(
        probe_pin_refusals(
            &edited(
                &ci,
                run,
                &format!("          export PROBE_TOOLCHAIN=stable\n{run}")
            ),
            &budgets
        ),
        ["checks: `PROBE_TOOLCHAIN` is set somewhere other than the job's env"]
    );
    // a ceiling with no record of its compiler
    assert_eq!(
        probe_pin_refusals(&ci, &first("\"compiler\": \"rustc 1.100.1 ")),
        ["docs/wasm-budgets.json: the combined slice's ceiling records no `rustc`"]
    );
}

/// A measurement workflow that gains a trigger other than a schedule is refused (#909):
/// `workflow_run` starts it after every run of the workflow it names, a push's among them.
/// The planted trigger's refusal is printed above by the panic hook.
#[test]
fn a_measurement_workflow_started_by_another_workflows_run_is_refused_909() {
    let bench = read(".github/workflows/bench.yml");
    let on = bench.find("\non:\n").expect("bench.yml's `on:`") + "\non:\n".len();
    let planted = format!(
        "{}  workflow_run:\n    workflows: [CI]\n    types: [completed]\n{}",
        &bench[..on],
        &bench[on..]
    );
    let mut said = String::new();
    grown::growing(vec![("bench.yml", planted)], || {
        let refusal = std::panic::catch_unwind(
            the_measurements_run_on_dispatch_and_before_a_tag_never_on_a_push,
        )
        .expect_err("bench.yml started by `workflow_run` passes");
        said = refusal
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
    });
    assert_eq!(
        said,
        "bench.yml starts on `workflow_run:`, neither a dispatch, a call nor a schedule"
    );
}

/// A job outside every required set, inserted first under `jobs:` with `condition`.
fn with_unrequired_job(ci: &str, condition: Option<&str>) -> String {
    let condition = condition.map_or(String::new(), |c| format!("    if: {c}\n"));
    edited(
        ci,
        "\njobs:\n",
        &format!(
            "\njobs:\n  extra:\n    name: Unrequired check\n{condition}    runs-on: ubuntu-latest\n"
        ),
    )
}

/// The line of `checks`' `msrv` step that reads the minimum compiler's number from the
/// manifest when the step runs, so `rust-version` is the one place the number is written.
const MSRV_READ: &str =
    "          msrv=$(sed -n 's/^rust-version = \"\\([0-9][0-9.]*\\)\"$/\\1/p' Cargo.toml)\n";

/// The number of the minimum compiler: the one `rust-version = "<number>"` line of
/// `Cargo.toml`, the form [`MSRV_READ`] reads.
fn manifest_rust_version(manifest: &str) -> Result<String, String> {
    let found: Vec<&str> = manifest
        .lines()
        .filter_map(|l| l.strip_prefix("rust-version = \""))
        .filter_map(|l| l.strip_suffix('"'))
        .filter(|n| {
            n.split('.')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        })
        .collect();
    match found.as_slice() {
        [one] => Ok((*one).to_owned()),
        _ => Err(format!(
            "Cargo.toml: {} `rust-version = \"<number>\"` lines, not one: the step reads none",
            found.len()
        )),
    }
}

/// What holds the minimum compiler's build to every pull request: `checks` (a context of every
/// pull request, [`REQUIRED_ON_MAIN`]) has the step `msrv`, which reads its compiler's number
/// from `rust-version` ([`MSRV_READ`]) and names no other, installs it beside `stable` without
/// making it any step's default, resolves the dependencies as msrv.yml does, and runs each
/// `cargo check` line of msrv.yml under that compiler; msrv.yml's own compiler is that number.
fn msrv_step_refusals(ci: &str, manifest: &str, msrv_yml: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let number = match manifest_rust_version(manifest) {
        Ok(n) => n,
        Err(e) => {
            errors.push(e);
            String::new()
        }
    };
    let Some(job) = job_text(ci, "checks") else {
        return vec!["ci.yml: no `checks` job".to_owned()];
    };
    let Some(open) = job.find("      - name: msrv\n        id: msrv\n") else {
        errors.push("checks: no step `msrv` builds the library on the minimum compiler".to_owned());
        return errors;
    };
    let rest = &job[open + 1..];
    let step = &rest[..rest.find("\n      - ").map_or(rest.len(), |at| at + 1)];
    if !step.contains(MSRV_READ) {
        errors.push("checks: `msrv` does not read its compiler from `rust-version`".to_owned());
    }
    if !step.contains("          test -n \"$msrv\"\n") {
        errors.push("checks: `msrv` runs on with no number read".to_owned());
    }
    for line in step.lines().map(str::trim) {
        let names_other = line
            .match_indices("cargo +")
            .any(|(at, _)| !line[at..].starts_with("cargo +$msrv "))
            || (line.contains("cargo \"+") && !line.contains("cargo \"+$msrv\" "))
            || line.contains("RUSTUP_TOOLCHAIN")
            || line.starts_with("toolchain:")
            || line.starts_with("rustup default")
            || line.starts_with("rustup override")
            || (line.starts_with("rustup toolchain install ")
                && !line.starts_with("rustup toolchain install \"$msrv\" "))
            || (line.starts_with("msrv=") && line != MSRV_READ.trim());
        if names_other {
            errors.push(format!(
                "checks: `msrv` names a compiler other than `rust-version`'s, or a default: `{line}`"
            ));
        }
    }
    if !step.contains(
        "          rustup toolchain install \"$msrv\" --profile minimal --target wasm32-unknown-unknown --no-self-update\n",
    ) {
        errors.push("checks: `msrv` does not install the number it reads, with wasm32".to_owned());
    }
    if !msrv_yml.contains("      CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS: fallback\n")
        || !step.contains("          CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS: fallback\n")
    {
        errors.push("checks: `msrv` does not resolve as msrv.yml resolves".to_owned());
    }
    let checks: Vec<&str> = msrv_yml
        .lines()
        .filter_map(|l| l.trim().strip_prefix("run: cargo check "))
        .collect();
    if checks.is_empty() {
        errors.push("msrv.yml: no `cargo check` line".to_owned());
    }
    for args in checks {
        if !step.contains(&format!(
            "          cargo \"+$msrv\" check {args} || verdict=1\n"
        )) {
            errors.push(format!(
                "checks: `msrv` does not run msrv.yml's `cargo check {args}`"
            ));
        }
    }
    if !step.trim_end().ends_with("\n          exit \"$verdict\"") {
        errors.push("checks: `msrv` does not end on its builds' verdict".to_owned());
    }
    let installs: Vec<&str> = msrv_yml
        .lines()
        .filter_map(|l| l.trim().strip_prefix("toolchain: "))
        .map(|t| t.trim_matches('"'))
        .collect();
    if !number.is_empty()
        && !installs.iter().all(|t| {
            *t == number
                || t.strip_prefix(number.as_str())
                    .is_some_and(|r| r.starts_with('.'))
        })
    {
        errors.push(format!(
            "msrv.yml: its compiler {installs:?} is not `rust-version` {number}"
        ));
    }
    errors
}

/// The `msrv` step of `checks`, byte for byte, from the first line of the comment above it to
/// its last line: what it installs, how it resolves, what it builds and how it reaches its
/// verdict. Any edit of these lines is red until this pin moves with it in the same diff, so
/// a planted reset of the verdict, a looser `RUSTFLAGS` or a build changed by a word is read
/// here; [`msrv_step_refusals`] holds the pin's relations to `Cargo.toml` and msrv.yml.
const MSRV_STEP: &str = r#"      # The library on the minimum compiler, on every event: the number is `rust-version` of
      # Cargo.toml, read here when the step runs, so a change of the minimum is that one line.
      # The compiler is installed by its number beside the job's (stable stays every other
      # step's default) and builds what msrv.yml checks before a tag, with every feature, native
      # and wasm32. Its dependencies are resolved as msrv.yml resolves them (to versions that
      # name a `rust-version` this compiler meets; the job's lock is resolved for stable), and
      # the job's lock is put back after, pass or fail; a lock the tree commits is used unchanged.
      - name: msrv
        id: msrv
        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}
        env:
          CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS: fallback
        run: |
          trap 'if [ $? -eq 0 ]; then echo "PASS msrv"; else echo "FAIL msrv"; fi' EXIT
          msrv=$(sed -n 's/^rust-version = "\([0-9][0-9.]*\)"$/\1/p' Cargo.toml)
          test -n "$msrv"
          rustup toolchain install "$msrv" --profile minimal --target wasm32-unknown-unknown --no-self-update
          tracked=false
          git ls-files --error-unmatch Cargo.lock > /dev/null 2>&1 && tracked=true
          rm -f "$RUNNER_TEMP/Cargo.lock.job"
          if [ "$tracked" = false ] && [ -f Cargo.lock ]; then mv Cargo.lock "$RUNNER_TEMP/Cargo.lock.job"; fi
          verdict=0
          cargo "+$msrv" check --lib --all-features || verdict=1
          cargo "+$msrv" check --lib --target wasm32-unknown-unknown --no-default-features --features "full,wasm" || verdict=1
          if [ "$tracked" = false ]; then rm -f Cargo.lock; fi
          if [ -f "$RUNNER_TEMP/Cargo.lock.job" ]; then mv "$RUNNER_TEMP/Cargo.lock.job" Cargo.lock; fi
          exit "$verdict"
"#;

/// The `msrv` step of `checks` as it stands: the comment lines directly above its `- name:`
/// line, the step, and every line up to the next step or comment at the steps' indent, the
/// trailing blank lines left out. `None` when the job has no such step or has it twice.
fn msrv_step_text(job: &str) -> Option<&str> {
    let key = "\n      - name: msrv\n";
    if job.matches(key).count() != 1 {
        return None;
    }
    let name = job.find(key)? + 1;
    let mut open = name;
    while let Some(prev) = job[..open - 1].rfind('\n') {
        if job[prev + 1..open].starts_with("      # ") {
            open = prev + 1;
        } else {
            break;
        }
    }
    let after = name + key.len() - 1;
    let close = ["\n      - ", "\n      #"]
        .iter()
        .filter_map(|n| job[after..].find(n).map(|at| after + at + 1))
        .min()
        .unwrap_or(job.len());
    Some(job[open..close].trim_end_matches('\n'))
}

/// What is wrong with `checks`' `msrv` step against [`MSRV_STEP`]: no such step, or the first
/// line where the two differ, the pin's and the workflow's.
fn msrv_step_pin_refusals(ci: &str) -> Vec<String> {
    let Some(job) = job_text(ci, "checks") else {
        return vec!["ci.yml: no `checks` job".to_owned()];
    };
    let Some(found) = msrv_step_text(job) else {
        return vec!["checks: not one step `msrv`".to_owned()];
    };
    let pin = MSRV_STEP.trim_end_matches('\n');
    if found == pin {
        return Vec::new();
    }
    let at = found
        .lines()
        .zip(pin.lines())
        .position(|(a, b)| a != b)
        .unwrap_or_else(|| found.lines().count().min(pin.lines().count()));
    vec![format!(
        "checks: the `msrv` step is not `MSRV_STEP` byte for byte (a change to it is a change to this test in the same diff); line {} of the pin is `{}`, found `{}`",
        at + 1,
        pin.lines().nth(at).unwrap_or("<end>"),
        found.lines().nth(at).unwrap_or("<end>"),
    )]
}

#[test]
fn every_pull_request_builds_the_library_on_the_compiler_rust_version_names() {
    assert!(REQUIRED_ON_MAIN.contains(&"checks"));
    let ci = read(".github/workflows/ci.yml");
    let pinned = msrv_step_pin_refusals(&ci);
    assert!(pinned.is_empty(), "{}", pinned.join("\n"));
    let errors = msrv_step_refusals(
        &ci,
        &read("Cargo.toml"),
        &read(".github/workflows/msrv.yml"),
    );
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // the pin itself holds what the step must, so a pin moved to a looser step is red too
    let pin_alone = msrv_step_refusals(
        &format!("jobs:\n  checks:\n    steps:\n{MSRV_STEP}\n      - name: Every gate passed\n"),
        &read("Cargo.toml"),
        &read(".github/workflows/msrv.yml"),
    );
    assert!(pin_alone.is_empty(), "{}", pin_alone.join("\n"));
}

#[test]
fn an_msrv_step_edited_by_one_line_is_refused() {
    let ci = read(".github/workflows/ci.yml");
    let refused = |planted: &str, line: usize| {
        let errors = msrv_step_pin_refusals(planted);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].starts_with(&format!(
                "checks: the `msrv` step is not `MSRV_STEP` byte for byte (a change to it is a change to this test in the same diff); line {line} of the pin is "
            )),
            "{errors:?}"
        );
    };
    let line_of = |needle: &str| {
        MSRV_STEP
            .lines()
            .position(|l| l.contains(needle))
            .expect("the pin's line")
            + 1
    };
    // the verdict reset after the builds, so a failed build exits 0
    let exit = "          exit \"$verdict\"\n";
    refused(
        &edited(&ci, exit, &format!("          verdict=0\n{exit}")),
        line_of("exit \"$verdict\""),
    );
    // the warnings msrv.yml denies let through by a step-level `RUSTFLAGS`
    let resolver = "          CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS: fallback\n";
    refused(
        &edited(
            &ci,
            resolver,
            &format!("{resolver}          RUSTFLAGS: \"\"\n"),
        ),
        line_of("run: |"),
    );
    // the native build without `--all-features`
    let native = "cargo \"+$msrv\" check --lib --all-features ||";
    refused(
        &edited(&ci, native, "cargo \"+$msrv\" check --lib ||"),
        line_of("--all-features"),
    );
    // the wasm32 build of another feature set
    let wasm = "--no-default-features --features \"full,wasm\" || verdict=1";
    refused(
        &edited(
            &ci,
            wasm,
            "--no-default-features --features \"wasm\" || verdict=1",
        ),
        line_of("full,wasm"),
    );
    // a key of the step added after its name, and the step gone
    refused(
        &edited(
            &ci,
            "        id: msrv\n",
            "        id: msrv\n        continue-on-error: true\n",
        ),
        line_of("if: ${{"),
    );
    let open = ci.find("      - name: msrv\n").expect("the step");
    let close = open
        + ci[open..]
            .find("\n\n      - name: Every gate passed\n")
            .expect("the next");
    assert_eq!(
        msrv_step_pin_refusals(&format!("{}{}", &ci[..open], &ci[close + 2..])),
        ["checks: not one step `msrv`"]
    );
}

#[test]
fn a_minimum_compiler_step_gone_or_apart_from_rust_version_is_refused() {
    let ci = read(".github/workflows/ci.yml");
    let manifest = read("Cargo.toml");
    let msrv_yml = read(".github/workflows/msrv.yml");
    let number = manifest_rust_version(&manifest).expect("the manifest's rust-version");
    // the step gone
    let open = ci.find("      - name: msrv\n").expect("the step");
    let close = open
        + ci[open..]
            .find("\n\n      - name: Every gate passed\n")
            .expect("the next");
    let without = format!("{}{}", &ci[..open], &ci[close + 2..]);
    assert_eq!(
        msrv_step_refusals(&without, &manifest, &msrv_yml),
        ["checks: no step `msrv` builds the library on the minimum compiler"]
    );
    // a number written in the step, apart from `rust-version`: on the read, the install, a build
    let read_line = MSRV_READ.trim_start();
    assert_eq!(
        msrv_step_refusals(&edited(&ci, read_line, "msrv=1.89\n"), &manifest, &msrv_yml),
        [
            "checks: `msrv` does not read its compiler from `rust-version`".to_owned(),
            "checks: `msrv` names a compiler other than `rust-version`'s, or a default: `msrv=1.89`"
                .to_owned(),
        ]
    );
    let install = "rustup toolchain install \"$msrv\" ";
    assert_eq!(
        msrv_step_refusals(&edited(&ci, install, "rustup toolchain install 1.89.0 "), &manifest, &msrv_yml),
        [
            "checks: `msrv` names a compiler other than `rust-version`'s, or a default: `rustup toolchain install 1.89.0 --profile minimal --target wasm32-unknown-unknown --no-self-update`",
            "checks: `msrv` does not install the number it reads, with wasm32",
        ]
    );
    let build = "cargo \"+$msrv\" check --lib --all-features";
    let refused = msrv_step_refusals(
        &edited(&ci, build, "cargo +1.89.0 check --lib --all-features"),
        &manifest,
        &msrv_yml,
    );
    assert_eq!(refused.len(), 2, "{refused:?}");
    assert!(refused[0].starts_with("checks: `msrv` names a compiler other than"));
    assert_eq!(
        refused[1],
        "checks: `msrv` does not run msrv.yml's `cargo check --lib --all-features`"
    );
    // the compiler made the default of every step after
    assert_eq!(
        msrv_step_refusals(&edited(&ci, install, &format!("rustup default \"$msrv\"\n          {install}")), &manifest, &msrv_yml),
        ["checks: `msrv` names a compiler other than `rust-version`'s, or a default: `rustup default \"$msrv\"`"]
    );
    // the dependencies resolved for stable, which a minimum compiler cannot build
    assert_eq!(
        msrv_step_refusals(&edited(&ci, "          CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS: fallback\n        run: |\n          trap 'if [ $? -eq 0 ]; then echo \"PASS msrv\"", "        run: |\n          trap 'if [ $? -eq 0 ]; then echo \"PASS msrv\""), &manifest, &msrv_yml),
        ["checks: `msrv` does not resolve as msrv.yml resolves"]
    );
    // a build of msrv.yml left out of the step
    let wasm = "          cargo \"+$msrv\" check --lib --target wasm32-unknown-unknown --no-default-features --features \"full,wasm\" || verdict=1\n";
    assert_eq!(
        msrv_step_refusals(&edited(&ci, wasm, ""), &manifest, &msrv_yml),
        ["checks: `msrv` does not run msrv.yml's `cargo check --lib --target wasm32-unknown-unknown --no-default-features --features \"full,wasm\"`"]
    );
    // `rust-version` moved, msrv.yml's compiler left; and a manifest the step cannot read
    let line = format!("rust-version = \"{number}\"\n");
    assert_eq!(
        msrv_step_refusals(
            &ci,
            &edited(&manifest, &line, "rust-version = \"1.89\"\n"),
            &msrv_yml
        ),
        [format!(
            "msrv.yml: its compiler [\"{}\"] is not `rust-version` 1.89",
            msrv_yml
                .lines()
                .find_map(|l| l.trim().strip_prefix("toolchain: "))
                .expect("toolchain")
                .trim_matches('"')
        )]
    );
    assert_eq!(
        msrv_step_refusals(
            &ci,
            &edited(&manifest, &line, "rust-version = '1.89'\n"),
            &msrv_yml
        ),
        ["Cargo.toml: 0 `rust-version = \"<number>\"` lines, not one: the step reads none"]
    );
}

/// Replaces `old` in `text` once, asserting it is there.
fn edited(text: &str, old: &str, new: &str) -> String {
    assert_eq!(text.matches(old).count(), 1, "the edit's site: {old}");
    text.replacen(old, new, 1)
}

#[test]
fn a_required_job_gated_off_pull_requests_is_refused() {
    let ci = read(".github/workflows/ci.yml");
    let lint = edited(
        &ci,
        "  lint:\n    name: lint\n",
        "  lint:\n    name: lint\n    if: github.event_name != 'pull_request'\n",
    );
    // `checks`, the one context of the job `checks` and `scripts-tests` (#1773)
    let verdict = grown::in_job(
        &ci,
        "checks-verdict",
        "    if: always()\n",
        "    if: always() && github.event_name != 'pull_request'\n",
    );
    for (text, name) in [(&lint, "lint"), (&verdict, "checks")] {
        assert_eq!(
            pr_refusals(text, "main", REQUIRED_ON_MAIN),
            [format!(
                "`{name}` is required on main but no job is proven to run it on a pull request into main"
            )]
        );
    }
    for job in ["checks", "scripts-tests"] {
        let off = grown::in_job_by(&ci, job, |body| {
            body.replacen(
                "\n    runs-on: ",
                "\n    if: github.event_name != 'pull_request'\n    runs-on: ",
                1,
            )
        });
        assert_eq!(
            pr_refusals(&off, "main", REQUIRED_ON_MAIN),
            [format!(
                "job `{job}` does not run on a pull request into main, and a job reporting a context required there needs it"
            )],
            "{job}"
        );
    }
}

#[test]
fn an_unrequired_job_left_on_pull_requests_is_refused() {
    let ci = with_unrequired_job(&read(".github/workflows/ci.yml"), None);
    let errors = pr_refusals(&ci, "main", REQUIRED_ON_MAIN);
    assert_eq!(
        errors,
        ["job `extra` runs `Unrequired check` on a pull request into main, not a required context there"]
    );
    // the old condition, off pull requests alone, puts it back on the push run
    let ci = with_unrequired_job(
        &read(".github/workflows/ci.yml"),
        Some("github.event_name != 'pull_request'"),
    );
    assert_eq!(
        pr_refusals(&ci, "main", REQUIRED_ON_MAIN),
        <[String; 0]>::default()
    );
    assert_eq!(
        push_refusals(&ci, "main", REQUIRED_ON_MAIN),
        ["job `extra` runs `Unrequired check` on a push to main, not a required context there"]
    );
}

#[test]
fn a_pull_request_only_job_on_a_push_is_refused() {
    // The job's own `if:` line is taken out, whatever stands between it and the job's name
    // (#909: the two on adjoining lines failed on a comment between them).
    let ci = grown::in_job(
        &read(".github/workflows/ci.yml"),
        "semver",
        "    if: github.event_name == 'pull_request' || github.event_name == 'merge_group'\n",
        "",
    );
    assert_eq!(
        push_refusals(&ci, "main", REQUIRED_ON_MAIN),
        ["job `semver` may run `semver` on a push to main, which cannot judge it"]
    );
}

/// #696: the seed off a push is a stale entry, and on a pull request a context no line requires.
#[test]
fn a_push_seed_off_the_push_or_on_a_pull_request_is_refused() {
    let seed = "    name: semver tool cache\n    if: (github.event_name == 'push' || github.event_name == 'schedule') && startsWith(github.ref, 'refs/heads/')\n";
    let ci = edited(
        &read(".github/workflows/ci.yml"),
        seed,
        "    name: semver tool cache\n    if: github.event_name == 'pull_request'\n",
    );
    assert_eq!(
        push_refusals(&ci, "main", REQUIRED_ON_MAIN),
        ["push seed `semver-tool-seed` is not proven to run on a push to main; delete the entry or restore the job"]
    );
    assert_eq!(
        pr_refusals(&ci, "main", REQUIRED_ON_MAIN),
        ["job `semver-tool-seed` runs `semver tool cache` on a pull request into main, not a required context there"]
    );
}

/// #347: a full-set exception naming no job, or a job that runs on an event it
/// covers, is refused naming the entry.
#[test]
fn a_stale_full_set_exception_is_refused_naming_the_entry() {
    let mut excuses = NOT_ON_THE_FULL_SET.to_vec();
    excuses.push(("lint", "*", "lint runs on every full set"));
    excuses.push(("gone", "tag", "no such job"));
    assert_eq!(
        full_refusals(&read(".github/workflows/ci.yml"), &excuses),
        [
            "full-set exception `lint` on *: the job runs (or may) on branch-dispatch; delete or narrow the entry",
            "full-set exception `gone` on tag names no job of ci.yml; delete the entry",
        ]
    );
}

#[test]
fn the_whole_test_matrix_on_a_pull_request_is_refused_cell_by_cell() {
    let ci = edited(
        &read(".github/workflows/ci.yml"),
        "os: ${{ fromJSON((github.event_name == 'workflow_dispatch' || startsWith(github.ref, 'refs/tags/')) && '[\"ubuntu-latest\", \"macos-15-intel\", \"windows-latest\"]' || '[\"ubuntu-latest\"]') }}",
        "os: [ubuntu-latest, macos-15-intel, windows-latest]",
    );
    let errors = pr_refusals(&ci, "main", REQUIRED_ON_MAIN);
    assert_eq!(
        errors,
        [
            "job `test` runs `Test Suite (macos-15-intel, stable)` on a pull request into main, not a required context there",
            "job `test` runs `Test Suite (windows-latest, stable)` on a pull request into main, not a required context there",
        ]
    );
    let errors = push_refusals(&ci, "main", REQUIRED_ON_MAIN);
    assert_eq!(
        errors,
        [
            "job `test` runs `Test Suite (macos-15-intel, stable)` on a push to main, not a required context there",
            "job `test` runs `Test Suite (windows-latest, stable)` on a push to main, not a required context there",
        ]
    );
}

#[test]
fn a_job_on_a_condition_the_parser_cannot_decide_is_refused_both_ways() {
    // the benchmarks job's old record trigger: a pull request whose body names a marker
    let ci = with_unrequired_job(
        &read(".github/workflows/ci.yml"),
        Some("contains(github.event.pull_request.body, '[docs]')"),
    );
    let errors = pr_refusals(&ci, "main", REQUIRED_ON_MAIN);
    assert_eq!(
        errors,
        ["job `extra` runs `Unrequired check` on a pull request into main, not a required context there"]
    );
    let ci = edited(
        &read(".github/workflows/ci.yml"),
        "  lint:\n    name: lint\n",
        "  lint:\n    name: lint\n    if: contains(github.event.pull_request.body, '[lint]')\n",
    );
    assert_eq!(pr_refusals(&ci, "main", REQUIRED_ON_MAIN).len(), 1);
}

#[test]
fn the_evaluator_reads_the_files_idioms() {
    let into_main = pull_request("main");
    let push = Event {
        name: "push",
        base_ref: "",
        git_ref: "refs/heads/beta",
    };
    let pr_or_main = "github.event_name != 'pull_request' || github.base_ref == 'main'";
    assert_eq!(evaluate(pr_or_main, &into_main), Value::Bool(true));
    assert_eq!(
        evaluate(pr_or_main, &pull_request("beta")),
        Value::Bool(false)
    );
    assert_eq!(evaluate(pr_or_main, &push), Value::Bool(true));
    assert_eq!(evaluate("${{ always() }}", &into_main), Value::Bool(true));
    assert_eq!(
        evaluate("needs.plan.outputs.count != '0'", &into_main),
        Value::Unknown
    );
    assert_eq!(
        evaluate("needs.plan.outputs.count != '0' && false", &into_main),
        Value::Bool(false)
    );
    assert_eq!(
        evaluate("!(github.event_name == 'PULL_REQUEST')", &into_main),
        Value::Bool(false)
    );
    assert_eq!(evaluate("inputs.record", &into_main), Value::Null);
    assert_eq!(
        evaluate("startsWith(github.ref, 'REFS/heads/')", &push),
        Value::Bool(true)
    );
    assert_eq!(
        evaluate("startsWith(github.ref, 'refs/tags/')", &push),
        Value::Bool(false)
    );
    assert_eq!(
        evaluate("startsWith(needs.a.outputs.b, 'x')", &push),
        Value::Unknown
    );
    assert_eq!(
        values(
            "${{ fromJSON(github.event_name == 'pull_request' && '[\"a\"]' || '[\"a\", \"b\"]') }}",
            &push
        ),
        Some(vec!["a".to_string(), "b".to_string()])
    );
}

/// The `sibling` job's cache rule (#1357): its `save-if`, read from `ci.yml`'s `sibling` job,
/// evaluated by the evaluator of the required set on each event that still starts a run, each a
/// refusal naming the event where the rule saves and should not, or does not save and should.
/// It saves on a dispatch on `main` alone (the nightly's, the weekly's), in `main`'s scope,
/// where a tag's call and a later dispatch restore it.
fn sibling_cache_refusals(ci: &str) -> Vec<String> {
    // the job's lines, to the next key at the jobs' indent
    let job: Vec<&str> = ci
        .split("\n  sibling:\n")
        .nth(1)
        .unwrap_or_default()
        .lines()
        .take_while(|line| line.trim().is_empty() || indent(line) > 2)
        .collect();
    let Some(rule) = job
        .iter()
        .find_map(|line| line.trim().strip_prefix("save-if: "))
    else {
        return vec!["the sibling job holds no cache save-if".to_owned()];
    };
    let dispatch = |git_ref: &'static str| Event {
        name: "workflow_dispatch",
        base_ref: "",
        git_ref,
    };
    let events: [(&str, Event, bool); 7] = [
        ("a pull request into main", pull_request("main"), false),
        ("a group of main's merge queue", merge_group(), false),
        ("a push to main", push("main"), false),
        ("the scheduled run", schedule(), false),
        ("a dispatch on main", dispatch("refs/heads/main"), true),
        (
            "a dispatch on another branch",
            dispatch("refs/heads/topic"),
            false,
        ),
        (
            "a tag's call",
            Event {
                name: "push",
                base_ref: "",
                git_ref: "refs/tags/v0.9.7",
            },
            false,
        ),
    ];
    events
        .iter()
        .filter_map(|(what, event, saves)| {
            let read = evaluate(rule, event).truthy();
            (read != Some(*saves)).then(|| {
                format!("the sibling cache on {what}: saves {read:?}, should save {saves}: {rule}")
            })
        })
        .collect()
}

#[test]
fn the_sibling_cache_is_saved_by_a_dispatch_on_main_alone_1357() {
    let ci = read(".github/workflows/ci.yml");
    assert_eq!(sibling_cache_refusals(&ci), Vec::<String>::new());
    let now = "save-if: ${{ github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' }}";
    let sibling = ci.split("\n  sibling:\n").nth(1).expect("the sibling job");
    assert_eq!(sibling.matches(now).count(), 1, "the plant's site");
    let plant = |rule: &str| {
        let (head, job) = ci.split_once("\n  sibling:\n").expect("the sibling job");
        sibling_cache_refusals(&format!(
            "{head}\n  sibling:\n{}",
            job.replacen(now, rule, 1)
        ))
    };
    for (rule, refused) in [
        // the form before #1357: a push to beta, which no run of the file is
        (
            "save-if: ${{ github.event_name == 'push' && github.ref == 'refs/heads/beta' }}",
            &["a dispatch on main"][..],
        ),
        (
            "save-if: ${{ github.event_name == 'workflow_dispatch' }}",
            &["a dispatch on another branch"][..],
        ),
        (
            "save-if: ${{ github.ref == 'refs/heads/main' }}",
            &["a push to main", "the scheduled run"][..],
        ),
        (
            "save-if: ${{ github.event_name != 'pull_request' && github.event_name != 'merge_group' }}",
            &["a push to main", "the scheduled run", "a dispatch on another branch", "a tag's call"][..],
        ),
    ] {
        let errors = plant(rule);
        assert_eq!(errors.len(), refused.len(), "{rule}: {errors:?}");
        for (error, what) in errors.iter().zip(refused) {
            assert!(error.starts_with(&format!("the sibling cache on {what}:")), "{rule}: {errors:?}");
        }
    }
}

/// The `sibling` job, byte for byte, from its key line to its last line (#853's third fold, the
/// scoped re-read of the second: a pin of the judging step alone left the job's other lines
/// open). A step inserted before the judging step (one rewriting `tests/sibling/column.json` or
/// `.github/scripts/sibling_harness.py`, or appending `BASH_ENV` to `$GITHUB_ENV`), a job `env:`
/// key (`BASH_ENV`, `PATH`, `PYTHONPATH`, `RUNNER_TEMP`), a `container:`, a `strategy:`, a
/// `timeout-minutes:`, another `runs-on:`, another action or `ref:` for the sibling's checkout,
/// a step after the judging one, and every change to the judging step itself (a
/// `continue-on-error`, a `|| true`, an `exit 0` or an `echo` before the harness, `exit "$rc"`
/// changed to `exit 0`, `--corpus all` narrowed, another shell) each change these bytes, so a
/// change to the job is a change to this constant in the same diff. `shell: bash` is GitHub's
/// `bash --noprofile --norc -eo pipefail {0}` (the runner's documented template for `bash`): the
/// block stops at the first failing command and a pipeline fails with its last failing member;
/// `set -euo pipefail` repeats it in the block, and the harness's own status is taken from
/// `PIPESTATUS[0]` between `set +e` and `set -e`. The pin is not in these bytes since #97's
/// judge lane: it lives in `tests/sibling/PIN`, read by the job's `pin` step (40 lower-case hex
/// digits and a newline, refused otherwise) and handed to the sibling's checkout and the judging
/// step as `steps.pin.outputs.sibling`, so a pin moves by a pull request of that file and the
/// re-recorded column alone, never by an edit of this job (`tests/arch_ci_sibling_judge_97.rs`
/// holds the file). The constant is data: the YAML as it stands.
const SIBLING_JOB: &str = r#"  sibling:
    name: sibling
    if: >-
      github.event_name != 'pull_request' && github.event_name != 'merge_group' &&
      github.event_name != 'schedule' && (github.event_name != 'push' || github.ref != 'refs/heads/main')
    runs-on: ubuntu-latest
    env:
      # The sibling's public edition (bsv-script-lean's home since 2026-10-27; the private
      # Calgooon repository is archived): no token is read. THE PIN lives in tests/sibling/PIN
      # (#97), one line of 40 hex digits, read by the step below: it moves by a pull request of
      # that file and the column re-recorded at it (tests/sibling/CLAUDE.md's one command with
      # `--record`, a commit of its own, Q97.6), never by an edit of this job. The script refuses
      # a column read at another commit (exit 2).
      SIBLING_REPOSITORY: Calhooon/bsv-script-lean
      CARGO_TARGET_DIR: ${{ github.workspace }}/sibling-target
    steps:
      - uses: actions/checkout@PINNED_COMMIT
        with:
          persist-credentials: false

      # the pin from its file: 40 lower-case hex digits and a newline, nothing else
      - name: Read the pin
        id: pin
        shell: bash
        run: |
          set -euo pipefail
          pin="$(cat tests/sibling/PIN)"
          printf '%s\n' "$pin" | cmp -s - tests/sibling/PIN
          [[ "$pin" =~ ^[0-9a-f]{40}$ ]]
          echo "sibling=$pin" >> "$GITHUB_OUTPUT"

      - name: The command's unit tests
        run: python3 -B -m unittest discover -s .github/scripts -p 'test_sibling_harness.py'

      # the harness, the pins it reads and the nine corpora (`harness/run:32`), nothing else
      - name: Check out the sibling at the pin
        uses: actions/checkout@PINNED_COMMIT
        with:
          repository: ${{ env.SIBLING_REPOSITORY }}
          ref: ${{ steps.pin.outputs.sibling }}
          path: sibling
          persist-credentials: false
          sparse-checkout-cone-mode: false
          sparse-checkout: |
            /harness/
            /docs/PROVENANCE.md
            /corpus/seed/
            /corpus/flow/
            /corpus/arith/
            /corpus/stack/
            /corpus/crypto/
            /corpus/bytes/
            /corpus/eras/
            /corpus/gen/
            /corpus/tx/

      # the harness's own toolchain file (`harness/rust-toolchain.toml`) names 1.95.0
      - name: Install Rust # zizmor: ignore[superfluous-actions] the one pinned action that installs Rust, its toolchain input read by the tests
        uses: dtolnay/rust-toolchain@PINNED_COMMIT
        with:
          toolchain: 1.95.0

      # saved by a dispatch on main (the nightly's, the weekly's), in main's scope, where a tag's
      # call and a later dispatch restore it
      - name: Cache the harness's build
        uses: Swatinem/rust-cache@PINNED_COMMIT
        with:
          shared-key: sibling
          workspaces: sibling/harness -> ../../sibling-target
          save-if: ${{ github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' }}

      - name: sibling
        shell: bash
        env:
          PIN: ${{ steps.pin.outputs.sibling }}
        run: |
          set -euo pipefail
          test "$(git -C sibling rev-parse HEAD)" = "$PIN"
          set +e
          python3 -B .github/scripts/sibling_harness.py run --tree . --sibling sibling \
            --corpus all --scratch "$RUNNER_TEMP/sibling-scratch" --out "$RUNNER_TEMP/sibling-out" \
            --column tests/sibling/column.json 2>&1 | tee "$RUNNER_TEMP/sibling.log"
          rc="${PIPESTATUS[0]}"
          set -e
          {
            echo '```'
            grep -E '^(VERDICTS|REASONS|sibling_harness: (GREEN|RED|SETUP))|^  ' "$RUNNER_TEMP/sibling.log" | head -200 || true
            echo '```'
          } >> "$GITHUB_STEP_SUMMARY"
          exit "$rc"
"#;

/// What every job of ci.yml inherits from the workflow, each block byte for byte (#853's third
/// fold): a workflow `env:` key (`BASH_ENV` among them) reaches the judging step's shell, the
/// `permissions:` its token, the `concurrency:` whether it is cancelled. ci.yml's workflow-level
/// keys are [`WORKFLOW_KEYS`] alone, so a `defaults:` (or any other key) is refused wherever it
/// sits in the file; a workflow `env:` that gains a key is a change to this test in the same diff.
const SIBLING_INHERITS: &[(&str, &str)] = &[
    (
        "permissions",
        r"permissions:
  contents: read
",
    ),
    (
        "concurrency",
        r"concurrency:
  group: ci-${{ github.event_name }}-${{ github.ref }}
  cancel-in-progress: ${{ !startsWith(github.ref, 'refs/tags/') }}
",
    ),
    (
        "env",
        r"env:
  CARGO_TERM_COLOR: always
  RUSTFLAGS: -Dwarnings
",
    ),
];

/// ci.yml's workflow-level keys, each once: the three [`SIBLING_INHERITS`] pins, the name, the
/// triggers (their path filters refused apart) and the jobs.
const WORKFLOW_KEYS: &[&str] = &["name", "on", "permissions", "concurrency", "env", "jobs"];

/// The block a key line opens: the line and every line under it, to the next line at the key's
/// indent or less that is neither blank nor a comment (a comment ends no YAML block, so a key
/// after a comment at the key's own indent is still inside), less the trailing blanks and the
/// trailing comments at that indent (the next key's preamble).
fn block<'a>(lines: &[&'a str], start: usize, depth: usize) -> Vec<&'a str> {
    let ends =
        |l: &&str| !l.trim().is_empty() && !l.trim_start().starts_with('#') && indent(l) <= depth;
    let rest = &lines[start + 1..];
    let end = rest.iter().position(ends).unwrap_or(rest.len());
    let mut out: Vec<&str> = std::iter::once(lines[start])
        .chain(rest[..end].iter().copied())
        .collect();
    while out.len() > 1
        && out.last().is_some_and(|l| {
            l.trim().is_empty() || (l.trim_start().starts_with('#') && indent(l) <= depth)
        })
    {
        out.pop();
    }
    out
}

/// The first difference of `found` (whose first line is ci.yml's line `line`) from `pinned`,
/// or `None` when they are equal byte for byte: the line number in ci.yml, the pinned line and
/// the line found, each quoted so that a space or a tab shows.
fn first_difference(
    what: &str,
    name: &str,
    found: &[&str],
    pinned: &str,
    line: usize,
) -> Option<String> {
    let text = found.iter().fold(String::new(), |mut out, l| {
        let _ = writeln!(out, "{l}");
        out
    });
    if text == pinned {
        return None;
    }
    let expected: Vec<&str> = pinned.lines().collect();
    let at = found
        .iter()
        .zip(&expected)
        .position(|(a, b)| a != b)
        .unwrap_or_else(|| found.len().min(expected.len()));
    let shown = |l: Option<&&str>| l.map_or_else(|| "<end>".to_string(), |l| format!("{l:?}"));
    Some(format!(
        "{what} is not {name} byte for byte (a change to it is a change to this test in the same diff): ci.yml line {}\n  expected: {}\n  found:    {}",
        line + at,
        shown(expected.get(at)),
        shown(found.get(at))
    ))
}

/// A cache step of ci.yml as [`cache_steps`] reads it.
struct CacheStep {
    /// Its first line's 1-based number.
    at: usize,
    /// Whether it is `Swatinem/rust-cache` (else `actions/cache`, `actions/cache/save` or
    /// `actions/cache/restore`).
    rust_cache: bool,
    /// The action and the commit it is pinned to, as its `uses:` line writes them, the comment
    /// after it left out (`Swatinem/rust-cache@d1527c8f...`).
    uses: String,
    /// Its `with:` inputs as (key, value), a block value (`|`) joined by newlines.
    inputs: Vec<(String, String)>,
}

/// Each cache step of ci.yml (a `Swatinem/rust-cache`, `actions/cache`, `actions/cache/save` or
/// `actions/cache/restore` step), read whole, its `with:` block included.
fn cache_steps(ci: &str) -> Vec<CacheStep> {
    let lines: Vec<&str> = ci.lines().collect();
    let mut out = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let used = l.trim_start().trim_start_matches("- ");
        if ![
            "uses: Swatinem/rust-cache@",
            "uses: actions/cache@",
            "uses: actions/cache/save@",
            "uses: actions/cache/restore@",
        ]
        .iter()
        .any(|action| used.starts_with(action))
        {
            continue;
        }
        // the step opens at the `- ` line at or above the `uses:` line
        let Some(open) = (0..=i)
            .rev()
            .find(|&j| lines[j].trim_start().starts_with("- "))
        else {
            continue;
        };
        let depth = indent(lines[open]);
        let step: Vec<&str> = std::iter::once(lines[open])
            .chain(
                lines[open + 1..]
                    .iter()
                    .copied()
                    .take_while(|l| l.trim().is_empty() || indent(l) > depth),
            )
            .collect();
        let mut inputs: Vec<(String, String)> = Vec::new();
        if let Some(with) = step.iter().position(|l| l.trim() == "with:") {
            let at = indent(step[with]);
            let mut child = None;
            for l in &step[with + 1..] {
                if l.trim().is_empty() || l.trim_start().starts_with('#') {
                    continue;
                }
                if indent(l) <= at {
                    break;
                }
                let deep = *child.get_or_insert_with(|| indent(l));
                if indent(l) > deep {
                    // a line of a block value
                    if let Some(last) = inputs.last_mut() {
                        if !last.1.is_empty() {
                            last.1.push('\n');
                        }
                        last.1.push_str(l.trim());
                    }
                    continue;
                }
                let (k, v) = l.trim().split_once(':').unwrap_or_else(|| (l.trim(), ""));
                let v = v.trim();
                let v = if v.starts_with('|') || v.starts_with('>') {
                    ""
                } else {
                    v.trim_matches(|c| c == '"' || c == '\'')
                };
                inputs.push((k.to_string(), v.to_string()));
            }
        }
        out.push(CacheStep {
            at: open + 1,
            rust_cache: used.starts_with("uses: Swatinem/rust-cache@"),
            uses: used
                .trim_start_matches("uses:")
                .split('#')
                .next()
                .unwrap_or_default()
                .trim()
                .to_string(),
            inputs,
        });
    }
    out
}

/// The files the cache steps' keys are made of, sorted, and the refusals of a step whose key
/// this rule cannot follow to a file. `Swatinem/rust-cache` at the commit ci.yml pins
/// (`d1527c8f`, v2.9.3) hashes into a key (`src/config.ts`): `.cargo/config.toml`,
/// `rust-toolchain` and `rust-toolchain.toml` at the checkout's root (line 157); for each
/// workspace the `workspaces` input names (`.` when none, the part before `->`, lines 145-152)
/// every `.cargo/config.toml`, `rust-toolchain` and `rust-toolchain.toml` at the workspace's
/// root or below it (lines 164-167, `${root}/**/`), each member's `Cargo.toml` (lines 170-172,
/// the members `cargo metadata --no-deps` names, `src/workspace.ts` lines 44-45) and the
/// workspace's `Cargo.lock` (line 220), every such step pinned to [`RUST_CACHE_PIN`]
/// ([`rust_cache_pin_refusals`]); and the rust version, the CARGO, CC, CFLAGS, CXX, CMAKE
/// and RUST variables and the `env-vars` input (lines 101-123) and the inputs of
/// [`KEY_INPUTS`], which ci.yml writes. So the list is: ci.yml itself; the three files at the
/// root; for a workspace of this tree its manifest, its lockfile and the three globs under it (a
/// manifest declaring `members` refused: its members' manifests are hashed too); for a
/// workspace of [`OUTSIDE_WORKSPACES`] the file naming its commit; and every file a key input
/// reads through `hashFiles(..)`, an expression other than that, `runner.os`/`runner.arch` and
/// `matrix.shard` refused as unreadable (`matrix.shard` only while every `shard:` of ci.yml is a
/// list of numbers written in it, [`literal_shards`], so ci.yml's own text holds its values). A `.cargo/config` without `.toml` is read by cargo and hashed by no
/// step, so a change to it alone leaves every key where it was.
/// Whether every `shard:` key of the workflow is a flow list of numbers written in its text.
fn literal_shards(ci: &str) -> bool {
    ci.lines()
        .filter_map(|l| l.trim_start().strip_prefix("shard:"))
        .all(|v| {
            v.trim()
                .strip_prefix('[')
                .and_then(|v| v.strip_suffix(']'))
                .is_some_and(|list| {
                    list.split(',').all(|n| {
                        !n.trim().is_empty() && n.trim().bytes().all(|b| b.is_ascii_digit())
                    })
                })
        })
}

fn cache_key_paths(ci: &str) -> (Vec<String>, Vec<String>) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut paths: Vec<String> = vec![".github/workflows/ci.yml".to_string()];
    let mut errors = Vec::new();
    for CacheStep {
        at,
        rust_cache,
        inputs,
        ..
    } in cache_steps(ci)
    {
        for (key, value) in &inputs {
            if !KEY_INPUTS.contains(&key.as_str()) || (!rust_cache && key != "key") {
                continue;
            }
            let mut rest = value.as_str();
            while let Some(open) = rest.find("${{") {
                let Some(close) = rest[open..].find("}}") else {
                    break;
                };
                let expr = rest[open + 3..open + close].trim();
                rest = &rest[open + close + 2..];
                if let Some(args) = expr
                    .strip_prefix("hashFiles(")
                    .and_then(|a| a.strip_suffix(')'))
                {
                    paths.extend(
                        args.split(',')
                            .map(|a| a.trim().trim_matches(|c| c == '\'' || c == '"').to_string()),
                    );
                } else if expr != "runner.os"
                    && expr != "runner.arch"
                    && !(expr == "matrix.shard" && literal_shards(ci))
                {
                    errors.push(format!(
                        "the cache step at line {at}: its `{key}` reads `{expr}`, which this rule cannot follow to a file"
                    ));
                }
            }
        }
        if !rust_cache {
            continue;
        }
        paths.extend(
            [
                ".cargo/config.toml",
                "rust-toolchain",
                "rust-toolchain.toml",
            ]
            .map(String::from),
        );
        let named = inputs
            .iter()
            .find(|(k, _)| k == "workspaces")
            .map_or(".", |(_, v)| v.as_str());
        for workspace in named.lines().map(str::trim).filter(|w| !w.is_empty()) {
            let dir = workspace
                .split("->")
                .next()
                .unwrap_or_default()
                .trim()
                .trim_end_matches('/');
            if let Some((_, pin, _)) = OUTSIDE_WORKSPACES.iter().find(|(w, _, _)| *w == dir) {
                paths.push((*pin).to_string());
                continue;
            }
            let prefix = if dir == "." || dir.is_empty() {
                String::new()
            } else {
                format!("{dir}/")
            };
            match fs::read_to_string(root.join(&prefix).join("Cargo.toml")) {
                Err(_) => errors.push(format!(
                    "the cache step at line {at} names the workspace `{dir}`, neither a manifest of this tree nor a row of OUTSIDE_WORKSPACES"
                )),
                Ok(manifest) if manifest.lines().any(|l| l.trim_start().starts_with("members")) => {
                    errors.push(format!(
                        "the cache step at line {at} names the workspace `{dir}`, whose members' manifests are hashed too: list them"
                    ));
                }
                Ok(_) => {}
            }
            for file in [
                "Cargo.toml",
                "Cargo.lock",
                "**/.cargo/config.toml",
                "**/rust-toolchain",
                "**/rust-toolchain.toml",
            ] {
                paths.push(format!("{prefix}{file}"));
            }
        }
    }
    paths.sort();
    paths.dedup();
    (paths, errors)
}

/// The `Swatinem/rust-cache` steps of `raw` (ci.yml's text as written, its pins not masked)
/// pinned to a commit other than [`RUST_CACHE_PIN`], whose hashing rule [`cache_key_paths`]
/// follows: each is refused until the rule is read again at its commit and the constant moved.
/// The other tests read the workflows through `action_pins::masked`, so that an update of an
/// action's id moves none of them; this one reads the id, since the list it derives is that
/// commit's.
fn rust_cache_pin_refusals(raw: &str) -> Vec<String> {
    cache_steps(raw)
        .into_iter()
        .filter(|step| step.rust_cache && step.uses != RUST_CACHE_PIN)
        .map(|CacheStep { at, uses, .. }| {
            format!(
                "the cache step at line {at} pins `{uses}`, not `{RUST_CACHE_PIN}`, whose `src/config.ts` this rule follows: read the new commit's rule and move RUST_CACHE_PIN"
            )
        })
        .collect()
}

/// ci.yml's text as written, its action pins not masked (a text `grown::growing` put in its
/// place read for it), for [`rust_cache_pin_refusals`] alone.
fn read_unmasked(path: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let text = fs::read_to_string(root.join(path))
        .unwrap_or_else(|e| panic!("read {path}: {e}"))
        .replace("\r\n", "\n");
    grown::or_grown(path, text)
}

/// ci.yml's triggers carry no `paths` or `paths-ignore` but the `push` trigger's `paths:`,
/// which is the set [`cache_key_paths`] derives from the cache steps of the same text, each once
/// (and its refusals with it): a pull request, a group of the merge queue, a dispatch and a
/// tag's call run on every change, so no required context is skipped by a path test. The
/// `schedule` trigger is [`SCHEDULE_CRONS`].
fn trigger_refusals(ci: &str) -> Vec<String> {
    let head = ci.split("\njobs:\n").next().unwrap_or_default();
    let mut errors = Vec::new();
    let mut trigger = "";
    let mut in_paths = false;
    let mut paths: Option<Vec<&str>> = None;
    let mut crons: Vec<&str> = Vec::new();
    for line in head.lines() {
        let key = line.trim_start();
        let indent = line.len() - key.len();
        if key.is_empty() || key.starts_with('#') {
            continue;
        }
        if indent == 0 {
            trigger = "";
            in_paths = false;
            continue;
        }
        if indent == 2 {
            trigger = key.trim_end_matches(':');
            in_paths = false;
            continue;
        }
        if indent == 4 {
            in_paths = false;
        }
        if key.starts_with("paths:") || key.starts_with("paths-ignore:") {
            if trigger == "push" && key == "paths:" && paths.is_none() {
                in_paths = true;
                paths = Some(Vec::new());
            } else {
                errors.push(format!(
                    "ci.yml's triggers carry a path filter: `{}`",
                    line.trim()
                ));
            }
            continue;
        }
        if in_paths {
            if let (Some(item), Some(list)) = (key.strip_prefix("- "), paths.as_mut()) {
                list.push(item.trim().trim_matches(|c| c == '\'' || c == '"'));
            }
        }
        if trigger == "schedule" {
            if let Some(cron) = key.strip_prefix("- cron: ") {
                crons.push(cron.trim_matches('"'));
            }
        }
    }
    let (keyed, unreadable) = cache_key_paths(ci);
    errors.extend(unreadable);
    match paths {
        None => errors.push(
            "ci.yml's push trigger has no `paths:`: a push runs the required set its pull request already ran"
                .to_string(),
        ),
        Some(list) => {
            let mut sorted = list.clone();
            sorted.sort_unstable();
            sorted.dedup();
            if sorted.len() != list.len() || sorted != keyed {
                errors.push(format!(
                    "ci.yml's push trigger's paths are {sorted:?}, not the files the cache steps' keys are made of, {keyed:?}"
                ));
            }
        }
    }
    if crons != SCHEDULE_CRONS {
        errors.push(format!(
            "ci.yml's schedule is {crons:?}, not {SCHEDULE_CRONS:?}"
        ));
    }
    errors
}

/// ci.yml's workflow-level keys are [`WORKFLOW_KEYS`], each once, wherever they sit in the file,
/// and each block of [`SIBLING_INHERITS`] is its pin byte for byte.
fn inherited_refusals(ci: &str) -> Vec<String> {
    let lines: Vec<&str> = ci.lines().collect();
    let mut seen: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (at, line) in lines.iter().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') || indent(line) > 0 {
            continue;
        }
        let key = line.split(':').next().unwrap_or(line);
        seen.entry(key).or_default().push(at);
    }
    let mut errors = Vec::new();
    for (key, at) in &seen {
        let numbers: Vec<String> = at.iter().map(|n| (n + 1).to_string()).collect();
        if !WORKFLOW_KEYS.contains(key) {
            errors.push(format!(
                "ci.yml carries a workflow-level `{key}:` the `sibling` job would inherit (line {}; the workflow's keys are WORKFLOW_KEYS alone)",
                numbers.join(", ")
            ));
        } else if at.len() > 1 {
            errors.push(format!(
                "ci.yml carries a workflow-level `{key}:` more than once (lines {})",
                numbers.join(", ")
            ));
        }
    }
    for (key, pinned) in SIBLING_INHERITS {
        let Some(&start) = seen.get(key).and_then(|at| at.first()) else {
            errors.push(format!(
                "ci.yml has no workflow-level `{key}:`, which SIBLING_INHERITS pins"
            ));
            continue;
        };
        let found = block(&lines, start, 0);
        let what = format!("the workflow's `{key}:` (every job inherits it)");
        let name = format!("SIBLING_INHERITS' `{key}`");
        errors.extend(first_difference(&what, &name, &found, pinned, start + 1));
    }
    errors
}

/// The `sibling` context is reported by ci.yml's `sibling` job alone: no second job of ci.yml
/// (a twin key, or another id with `name: sibling`) and no job of another workflow carries it, so
/// a green twin cannot stand beside the judging job. A name written as an expression is not read.
fn sibling_context_refusals(ci: &str, others: &[(String, String)]) -> Vec<String> {
    let reports = |job: &Job| {
        job.name.as_deref().map_or(job.id.as_str(), |n| {
            n.trim_matches(|c| c == '\'' || c == '"')
        }) == "sibling"
    };
    let mut errors = Vec::new();
    let ids: Vec<String> = jobs(ci)
        .iter()
        .filter(|j| reports(j))
        .map(|j| j.id.clone())
        .collect();
    if ids != ["sibling"] {
        errors.push(format!(
            "the `sibling` context is reported by ci.yml's jobs {ids:?}: by the `sibling` job alone"
        ));
    }
    for (file, text) in others {
        for job in jobs(text)
            .iter()
            .filter(|j| reports(j) || j.id == "sibling")
        {
            errors.push(format!(
                "{file}'s job `{}` reports `sibling`: ci.yml's `sibling` job alone may",
                job.id
            ));
        }
    }
    errors
}

/// The named rules over the job's lines: what each change would do, beside the pin's bytes.
/// The job's own `if:` reads only the event (`github.event_name`, `github.base_ref`,
/// `github.ref`), the job has no `needs:` (a skipped plan job would skip it), no step of it
/// carries an `if:`, no line carries `continue-on-error`, the job carries no `defaults:` or
/// `shell:` (the step names its shell), and its `sibling` step runs the harness.
fn job_rule_refusals(ci: &str, job: &[&str]) -> Vec<String> {
    let mut errors = Vec::new();
    if let Some(job) = jobs(ci).into_iter().find(|j| j.id == "sibling") {
        if !job.needs.is_empty() {
            errors.push(format!(
                "job `sibling` needs {:?}: a skipped job would skip it",
                job.needs
            ));
        }
        let condition = job.condition.unwrap_or_default();
        let unquoted: String = condition
            .split('\'')
            .step_by(2)
            .collect::<Vec<_>>()
            .join(" ");
        let read: Vec<&str> = unquoted
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .filter(|word| word.contains('.'))
            .filter(|word| !["github.event_name", "github.base_ref", "github.ref"].contains(word))
            .collect();
        if !read.is_empty() {
            errors.push(format!(
                "job `sibling`'s `if:` reads more than the event ({}): `{condition}`",
                read.join(", ")
            ));
        }
    }
    for line in &job[1..] {
        let text = line.trim_start().trim_start_matches("- ");
        if text.starts_with('#') {
            continue;
        }
        if text.starts_with("continue-on-error:") {
            errors.push(format!(
                "job `sibling` carries `continue-on-error`: `{}`",
                line.trim()
            ));
        }
        if indent(line) == 4 && (text.starts_with("defaults:") || text.starts_with("shell:")) {
            errors.push(format!(
                "job `sibling` carries `{}`: the judging step's shell is its own",
                line.trim()
            ));
        }
        if indent(line) > 4 && text.starts_with("if:") {
            errors.push(format!(
                "a step of `sibling` carries a condition: `{}`",
                line.trim()
            ));
        }
    }
    match job.iter().position(|l| l.trim() == "- name: sibling") {
        None => errors.push("job `sibling` has no step named `sibling`".to_string()),
        Some(at) => {
            let mut step = job[at + 1..]
                .iter()
                .take_while(|l| !l.trim_start().starts_with("- "));
            if !step.any(|l| l.contains("sibling_harness.py run")) {
                errors.push("the `sibling` step does not run `sibling_harness.py run`".to_string());
            }
        }
    }
    errors
}

/// The `sibling` job judges on every event it runs on (#97's fold, the captain's ruling of
/// 2026-11-10), and nothing in ci.yml can turn it green without judging (#853's second and third
/// folds): its triggers carry no path filter but the `push` trigger's `paths:`, the files the
/// cache steps' keys are made of ([`trigger_refusals`]), which no pull request reads (the job
/// judges every dispatch whatever it changes), what it inherits from the workflow is
/// [`SIBLING_INHERITS`] and [`WORKFLOW_KEYS`], its whole text is [`SIBLING_JOB`] byte for byte,
/// and the named rules of [`job_rule_refusals`] say why a change would matter. A required context
/// whose job or judging step is skipped by a path test reports success without a judgment.
fn sibling_refusals(ci: &str) -> Vec<String> {
    let mut errors = trigger_refusals(ci);
    errors.extend(inherited_refusals(ci));
    let lines: Vec<&str> = ci.lines().collect();
    let Some(start) = lines.iter().position(|l| *l == "  sibling:") else {
        errors.push("no `sibling` job in ci.yml".to_string());
        return errors;
    };
    let job = block(&lines, start, 2);
    errors.extend(job_rule_refusals(ci, &job));
    errors.extend(first_difference(
        "the `sibling` job",
        "SIBLING_JOB",
        &job,
        SIBLING_JOB,
        start + 1,
    ));
    errors
}

/// The workflows other than ci.yml, by file name.
fn other_workflows() -> Vec<(String, String)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".github/workflows");
    let mut out: Vec<(String, String)> = fs::read_dir(&root)
        .expect("the workflows")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|n| {
            std::path::Path::new(n)
                .extension()
                .is_some_and(|ext| ext == "yml")
                && n != "ci.yml"
        })
        .map(|n| {
            let text = read(&format!(".github/workflows/{n}"));
            (n, text)
        })
        .collect();
    out.sort();
    out
}

const JOB_PINNED: &str = "the `sibling` job is not SIBLING_JOB byte for byte";

#[test]
fn the_sibling_job_judges_on_every_event_it_runs_on_with_no_reach_filter_97() {
    let ci = read(".github/workflows/ci.yml");
    let errors = sibling_refusals(&ci);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let errors = sibling_context_refusals(&ci, &other_workflows());
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // the judging step behind a path output, as at 4d81e9da
    let step = edited(
        &ci,
        "      - name: sibling\n        shell: bash\n",
        "      - name: sibling\n        if: steps.plan.outputs.reached == 'true'\n        shell: bash\n",
    );
    let errors = sibling_refusals(&step);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert_eq!(
        errors[0],
        "a step of `sibling` carries a condition: `if: steps.plan.outputs.reached == 'true'`"
    );
    assert!(errors[1].starts_with(JOB_PINNED), "{errors:?}");
    // the job behind a plan job's output
    let job = edited(
        &ci,
        "      github.event_name != 'schedule' && (github.event_name != 'push' || github.ref != 'refs/heads/main')\n    runs-on: ubuntu-latest\n    env:\n      # The sibling's public edition",
        "      github.event_name != 'schedule' && (github.event_name != 'push' || github.ref != 'refs/heads/main') &&\n      needs.plan.outputs.reached == 'true'\n    needs: plan\n    runs-on: ubuntu-latest\n    env:\n      # The sibling's public edition",
    );
    let errors = sibling_refusals(&job);
    assert_eq!(errors.len(), 3, "{errors:?}");
    assert!(
        errors[0].starts_with("job `sibling` needs [\"plan\"]"),
        "{errors:?}"
    );
    assert!(
        errors[1].starts_with("job `sibling`'s `if:` reads more than the event"),
        "{errors:?}"
    );
    assert!(errors[2].starts_with(JOB_PINNED), "{errors:?}");
    // a path filter on the trigger
    let paths = edited(
        &ci,
        "  pull_request:\n    branches: [main]\n",
        "  pull_request:\n    branches: [main]\n    paths: ['src/script/**']\n",
    );
    assert_eq!(
        sibling_refusals(&paths),
        ["ci.yml's triggers carry a path filter: `paths: ['src/script/**']`"]
    );
    // the harness taken out of the judging step
    let gone = edited(
        &ci,
        "python3 -B .github/scripts/sibling_harness.py run --tree .",
        "echo skipped --tree .",
    );
    let errors = sibling_refusals(&gone);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert_eq!(
        errors[0],
        "the `sibling` step does not run `sibling_harness.py run`"
    );
    assert!(errors[1].starts_with(JOB_PINNED), "{errors:?}");
}

/// The seven ways the cold and rule re-reads of #853's fold ended green without judging, each
/// planted alone in ci.yml and each refused, plus a job `defaults:` and a workflow `defaults:`.
#[test]
fn the_sibling_step_is_pinned_and_no_failure_of_it_is_absorbed_97() {
    let ci = read(".github/workflows/ci.yml");
    let harness = "python3 -B .github/scripts/sibling_harness.py run --tree . --sibling sibling";
    let plants: [(&str, &str, String, &str); 7] = [
        (
            "continue-on-error on the step",
            "      - name: sibling\n        shell: bash\n",
            "      - name: sibling\n        continue-on-error: true\n        shell: bash\n".into(),
            "job `sibling` carries `continue-on-error`: `continue-on-error: true`",
        ),
        (
            "`|| true` after the harness",
            "--column tests/sibling/column.json 2>&1 | tee \"$RUNNER_TEMP/sibling.log\"\n",
            "--column tests/sibling/column.json 2>&1 | tee \"$RUNNER_TEMP/sibling.log\" || true\n"
                .into(),
            JOB_PINNED,
        ),
        (
            "an `exit 0` before the harness",
            &format!("          set +e\n          {harness}"),
            format!("          set +e\n          exit 0\n          {harness}"),
            JOB_PINNED,
        ),
        (
            "an `echo` before the harness",
            harness,
            format!("echo {harness}"),
            JOB_PINNED,
        ),
        (
            "`exit \"$rc\"` changed to `exit 0`",
            "          exit \"$rc\"\n",
            "          exit 0\n".into(),
            JOB_PINNED,
        ),
        (
            "`--corpus all` narrowed to one corpus",
            "            --corpus all --scratch",
            "            --corpus seed --scratch".into(),
            JOB_PINNED,
        ),
        (
            "the step's shell changed",
            "      - name: sibling\n        shell: bash\n",
            "      - name: sibling\n        shell: sh\n".into(),
            JOB_PINNED,
        ),
    ];
    for (what, old, new, refusal) in &plants {
        let errors = sibling_refusals(&edited(&ci, old, new));
        assert!(
            errors.iter().any(|e| e.starts_with(refusal)),
            "{what}: not refused: {errors:?}"
        );
    }
    // continue-on-error on the job: its line named, the job's bytes changed
    let site = "      github.event_name != 'schedule' && (github.event_name != 'push' || github.ref != 'refs/heads/main')\n    runs-on: ubuntu-latest\n    env:\n      # The sibling's public edition";
    let job = edited(
        &ci,
        site,
        &site.replace(
            "    runs-on: ubuntu-latest\n",
            "    runs-on: ubuntu-latest\n    continue-on-error: true\n",
        ),
    );
    let errors = sibling_refusals(&job);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert_eq!(
        errors[0],
        "job `sibling` carries `continue-on-error`: `continue-on-error: true`"
    );
    assert!(errors[1].starts_with(JOB_PINNED), "{errors:?}");
    // a job `defaults:` naming another shell
    let defaults = edited(
        &ci,
        site,
        &site.replace(
            "    runs-on: ubuntu-latest\n",
            "    runs-on: ubuntu-latest\n    defaults:\n      run:\n        shell: sh {0}\n",
        ),
    );
    let errors = sibling_refusals(&defaults);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert_eq!(
        errors[0],
        "job `sibling` carries `defaults:`: the judging step's shell is its own"
    );
    assert!(errors[1].starts_with(JOB_PINNED), "{errors:?}");
    // a workflow `defaults:`
    let workflow = edited(
        &ci,
        "\npermissions:\n",
        "\ndefaults:\n  run:\n    shell: sh {0}\npermissions:\n",
    );
    let errors = sibling_refusals(&workflow);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].starts_with(
            "ci.yml carries a workflow-level `defaults:` the `sibling` job would inherit"
        ),
        "{errors:?}"
    );
}

/// The ways a pin of the judging step alone left the job green without judging (#853's third
/// fold, the second fold's scoped re-read), each planted alone in ci.yml and each refused by the
/// pin of the whole job or of what it inherits, and the failure's form: the line in ci.yml, the
/// pinned line, the line found.
#[test]
fn the_sibling_job_and_what_it_inherits_are_pinned_whole_97() {
    let ci = read(".github/workflows/ci.yml");
    let judging = "      - name: sibling\n        shell: bash\n";
    let before = |run: &str| format!("      - name: prepare\n        run: {run}\n\n{judging}");
    let at_runs_on = "    runs-on: ubuntu-latest\n    env:\n      # The sibling's public edition";
    let job_key = |key: &str| {
        format!("    runs-on: ubuntu-latest\n{key}    env:\n      # The sibling's public edition")
    };
    let pin = "      SIBLING_REPOSITORY: Calhooon/bsv-script-lean\n";
    let job_env = |key: &str| format!("{pin}      {key}\n");
    let checkout = "      - name: Check out the sibling at the pin\n        uses: actions/checkout@PINNED_COMMIT\n";
    let job_plants: Vec<(&str, &str, String)> = vec![
        ("a step before the judging one rewriting the column", judging, before("echo '{}' > tests/sibling/column.json")),
        ("a step before the judging one rewriting the judge", judging, before("echo 'print(\"GREEN\")' > .github/scripts/sibling_harness.py")),
        ("a step before the judging one writing BASH_ENV", judging, before("echo BASH_ENV=./evil.sh >> \"$GITHUB_ENV\"")),
        ("a job env: BASH_ENV", pin, job_env("BASH_ENV: ./evil.sh")),
        ("a job env: PATH", pin, job_env("PATH: ./bin")),
        ("a job env: PYTHONPATH", pin, job_env("PYTHONPATH: ./shadow")),
        ("a job env: RUNNER_TEMP", pin, job_env("RUNNER_TEMP: ./shadow")),
        ("a job container:", at_runs_on, job_key("    container: python:3\n")),
        ("another action for the sibling's checkout", checkout, checkout.replace("actions/checkout@PINNED_COMMIT", "someone/checkout@v4")),
        ("the sibling checkout's ref changed", "          ref: ${{ steps.pin.outputs.sibling }}\n", "          ref: main\n".into()),
        ("the pin back in the job's env", pin, format!("{pin}      SIBLING_PIN: 1c051eaef1077cc95e5d1618686d5efacc4aa097\n")),
        ("the pin's file check loosened", "          [[ \"$pin\" =~ ^[0-9a-f]{40}$ ]]\n", "          [[ \"$pin\" =~ ^[0-9a-fA-F]+$ ]]\n".into()),
        ("the pin step dropped from the judging step's comparison", "          test \"$(git -C sibling rev-parse HEAD)\" = \"$PIN\"\n", String::new()),
        ("a step after the judging one on failure()", "          exit \"$rc\"\n", "          exit \"$rc\"\n\n      - name: rescue\n        if: failure()\n        run: exit 0\n".into()),
        ("timeout-minutes: 0", at_runs_on, job_key("    timeout-minutes: 0\n")),
        ("runs-on changed", at_runs_on, at_runs_on.replace("ubuntu-latest", "self-hosted")),
        ("a strategy: added", at_runs_on, job_key("    strategy:\n      matrix:\n        os: [ubuntu-latest]\n")),
        ("a job key behind a comment at the job's indent", "          exit \"$rc\"\n", "          exit \"$rc\"\n  # an aside\n    continue-on-error: true\n".into()),
        ("one byte changed in a comment of the job", "THE PIN lives in tests/sibling/PIN", "THE PIN lives in tests/sibling/PINS".into()),
    ];
    for (what, old, new) in &job_plants {
        let errors = sibling_refusals(&edited(&ci, old, new));
        assert!(
            errors.iter().any(|e| e.starts_with(JOB_PINNED)),
            "{what}: not refused: {errors:?}"
        );
    }
    let env = "env:\n  CARGO_TERM_COLOR: always\n  RUSTFLAGS: -Dwarnings\n";
    let workflow_plants: Vec<(&str, &str, String, &str)> = vec![
        ("a workflow env: BASH_ENV", env, format!("{env}  BASH_ENV: ./evil.sh\n"), "the workflow's `env:` (every job inherits it) is not SIBLING_INHERITS' `env`"),
        ("a workflow env: key behind a column-0 comment", env, format!("{env}# an aside\n  BASH_ENV: ./evil.sh\n"), "the workflow's `env:` (every job inherits it) is not SIBLING_INHERITS' `env`"),
        ("the permissions widened", "permissions:\n  contents: read\n", "permissions:\n  contents: write\n".into(), "the workflow's `permissions:` (every job inherits it) is not SIBLING_INHERITS' `permissions`"),
        ("the concurrency changed", "  cancel-in-progress: ${{ !startsWith(github.ref, 'refs/tags/') }}\n", "  cancel-in-progress: true\n".into(), "the workflow's `concurrency:` (every job inherits it) is not SIBLING_INHERITS' `concurrency`"),
        ("a second workflow env:", "\njobs:\n", "\nenv:\n  BASH_ENV: ./evil.sh\n\njobs:\n".into(), "ci.yml carries a workflow-level `env:` more than once"),
    ];
    for (what, old, new, refusal) in &workflow_plants {
        let errors = sibling_refusals(&edited(&ci, old, new));
        assert!(
            errors.iter().any(|e| e.starts_with(refusal)),
            "{what}: not refused: {errors:?}"
        );
    }
    // a workflow `defaults:` after the jobs, at the file's end
    let late = format!("{ci}defaults:\n  run:\n    shell: sh {{0}}\n");
    assert!(
        sibling_refusals(&late)
            .iter()
            .any(|e| e.starts_with("ci.yml carries a workflow-level `defaults:`")),
        "a late defaults: not refused"
    );
    // the failure's form: the line in ci.yml, the pinned line, the line found
    let exit = ci
        .lines()
        .position(|l| l == "          exit \"$rc\"")
        .expect("the exit line")
        + 1;
    let errors = sibling_refusals(&edited(
        &ci,
        "          exit \"$rc\"\n",
        "          exit 0\n",
    ));
    assert_eq!(
        errors,
        [format!("{JOB_PINNED} (a change to it is a change to this test in the same diff): ci.yml line {exit}\n  expected: \"          exit \\\"$rc\\\"\"\n  found:    \"          exit 0\"")]
    );
    // a green twin of the context, in ci.yml and in another workflow
    let twin = format!("{ci}  sibling-twin:\n    name: sibling\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n");
    assert_eq!(
        sibling_context_refusals(&twin, &[]),
        ["the `sibling` context is reported by ci.yml's jobs [\"sibling\", \"sibling-twin\"]: by the `sibling` job alone"]
    );
    let other = (
        "other.yml".to_string(),
        "on: pull_request\njobs:\n  green:\n    name: 'sibling'\n    runs-on: ubuntu-latest\n"
            .to_string(),
    );
    assert_eq!(
        sibling_context_refusals(&ci, &[other]),
        ["other.yml's job `green` reports `sibling`: ci.yml's `sibling` job alone may"]
    );
}

/// The guard's tests hold on workflows that gained what its rules allow (#909): `bench.yml` a
/// weekly schedule beside its dispatch and its call (no push and no pull request starts it),
/// and `semver` a comment between its name and its condition. Until #909 one test compared
/// the measurement workflows' triggers with a list of two, and another asked for the job's
/// name and condition on adjoining lines.
#[test]
fn the_guards_tests_hold_on_workflows_that_gained_what_the_rules_allow_909() {
    let bench = read(".github/workflows/bench.yml");
    let on = bench.find("\non:\n").expect("bench.yml's `on:`") + "\non:\n".len();
    let bench = format!(
        "{}  schedule:\n    - cron: '17 3 * * 0'\n{}",
        &bench[..on],
        &bench[on..]
    );
    let ci = grown::in_job_by(&read(".github/workflows/ci.yml"), "semver", |job| {
        let name = "    name: semver\n";
        assert!(job.contains(name));
        job.replacen(
            name,
            &format!("{name}    # a comment the rule allows (#909)\n"),
            1,
        )
    });
    grown::growing(vec![("bench.yml", bench), ("ci.yml", ci)], || {
        assert!(read(".github/workflows/bench.yml").contains("  schedule:\n"));
        assert!(read(".github/workflows/ci.yml").contains("(#909)\n    if: "));
        grown::holding(&[
            (
                "a_pull_request_into_main_runs_exactly_mains_required_set",
                a_pull_request_into_main_runs_exactly_mains_required_set,
            ),
            (
                "a_push_to_main_runs_exactly_mains_required_set",
                a_push_to_main_runs_exactly_mains_required_set,
            ),
            (
                "documentation_is_a_pr_and_push_gate_with_warnings_denied",
                documentation_is_a_pr_and_push_gate_with_warnings_denied,
            ),
            (
                "benchmark_comparisons_skip_tags_and_allow_branch_dispatches_and_pr_callers",
                benchmark_comparisons_skip_tags_and_allow_branch_dispatches_and_pr_callers,
            ),
            (
                "a_dispatch_and_a_tags_call_run_every_job_and_the_whole_matrix",
                a_dispatch_and_a_tags_call_run_every_job_and_the_whole_matrix,
            ),
            (
                "the_measurements_run_on_dispatch_and_before_a_tag_never_on_a_push",
                the_measurements_run_on_dispatch_and_before_a_tag_never_on_a_push,
            ),
            (
                "a_required_job_gated_off_pull_requests_is_refused",
                a_required_job_gated_off_pull_requests_is_refused,
            ),
            (
                "an_unrequired_job_left_on_pull_requests_is_refused",
                an_unrequired_job_left_on_pull_requests_is_refused,
            ),
            (
                "a_pull_request_only_job_on_a_push_is_refused",
                a_pull_request_only_job_on_a_push_is_refused,
            ),
            (
                "a_push_seed_off_the_push_or_on_a_pull_request_is_refused",
                a_push_seed_off_the_push_or_on_a_pull_request_is_refused,
            ),
            (
                "a_stale_full_set_exception_is_refused_naming_the_entry",
                a_stale_full_set_exception_is_refused_naming_the_entry,
            ),
            (
                "the_whole_test_matrix_on_a_pull_request_is_refused_cell_by_cell",
                the_whole_test_matrix_on_a_pull_request_is_refused_cell_by_cell,
            ),
            (
                "a_job_on_a_condition_the_parser_cannot_decide_is_refused_both_ways",
                a_job_on_a_condition_the_parser_cannot_decide_is_refused_both_ways,
            ),
            (
                "the_evaluator_reads_the_files_idioms",
                the_evaluator_reads_the_files_idioms,
            ),
            (
                "the_sibling_job_judges_on_every_event_it_runs_on_with_no_reach_filter_97",
                the_sibling_job_judges_on_every_event_it_runs_on_with_no_reach_filter_97,
            ),
            (
                "the_sibling_step_is_pinned_and_no_failure_of_it_is_absorbed_97",
                the_sibling_step_is_pinned_and_no_failure_of_it_is_absorbed_97,
            ),
            (
                "the_sibling_job_and_what_it_inherits_are_pinned_whole_97",
                the_sibling_job_and_what_it_inherits_are_pinned_whole_97,
            ),
        ]);
    });
}

/// The scripts' own test files: every `test_*.py` under `.github/scripts`.
fn scripts_test_files() -> Vec<String> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".github/scripts");
    let mut found: Vec<String> = fs::read_dir(&root)
        .expect("read .github/scripts")
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| {
            name.starts_with("test_")
                && std::path::Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext == "py")
        })
        .collect();
    found.sort();
    found
}

/// The scripts' test files that no `unittest discover` line names, by its `-p` pattern, in
/// a job of `ci` that a pull request into `main` is proven to run (this file's reading of
/// each job's `if:` and `needs:`; a step's own `if:` is not read).
fn unrun_scripts_tests(ci: &str, files: &[String]) -> Vec<String> {
    let all = jobs(ci);
    let ran = runs(&all, &pull_request("main"));
    let on_a_pull_request: String = all
        .iter()
        .filter(|job| ran.get(&job.id) == Some(&Some(true)))
        .map(|job| grown::job_text(ci, &job.id))
        .collect();
    let patterns: Vec<&str> = on_a_pull_request
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| {
            line.split("python3 -B -m unittest discover -s .github/scripts -p '")
                .nth(1)
        })
        .filter_map(|rest| rest.split('\'').next())
        .collect();
    files
        .iter()
        .filter(|file| {
            !patterns
                .iter()
                .any(|pattern| match pattern.split_once('*') {
                    Some((head, tail)) => {
                        file.len() >= head.len() + tail.len()
                            && file.starts_with(head)
                            && file.ends_with(tail)
                    }
                    None => pattern == file,
                })
        })
        .cloned()
        .collect()
}

#[test]
fn every_scripts_test_file_is_run_by_a_job_of_a_pull_request() {
    // RED before the mutants-entries step ran `test_nightly_mutants.py`: the nightly run alone
    // ran it, and a file added to a measured surface stopped the night after its merge.
    let ci = read(".github/workflows/ci.yml");
    let files = scripts_test_files();
    assert!(files.contains(&"test_nightly_mutants.py".to_owned()));
    let unrun = unrun_scripts_tests(&ci, &files);
    assert!(
        unrun.is_empty(),
        "no job a pull request runs names: {}",
        unrun.join(", ")
    );
    // the line out of the step again: the file is named
    let without = edited(
        &ci,
        "          TMPDIR=\"$RUNNER_TEMP\" python3 -B -m unittest discover -s .github/scripts -p 'test_nightly_mutants.py'\n",
        "",
    );
    assert_eq!(
        unrun_scripts_tests(&without, &files),
        ["test_nightly_mutants.py"]
    );
}

/// The count of main's required contexts section 7 of `docs/ARCH-RULES.md` does not state as
/// the constant holds it, or `None`.
fn first_differing_rules_count(rules: &str) -> Option<String> {
    let counts = [format!(
        "`REQUIRED_ON_MAIN` ({})",
        rules::words(REQUIRED_ON_MAIN.len())
    )];
    rules::first_missing_phrase("7.", rules::section(rules, "7."), &counts)
}

#[test]
fn the_rules_count_the_required_contexts_as_the_tests() {
    assert_eq!(first_differing_rules_count(&rules::document()), None);
}

#[test]
fn a_rules_count_of_required_contexts_that_differs_is_named() {
    let rules = rules::document();
    let held = format!(
        "`REQUIRED_ON_MAIN` ({})",
        rules::words(REQUIRED_ON_MAIN.len())
    );
    assert!(
        rules.contains(&held),
        "the plant found no count of main's contexts"
    );
    let changed = rules.replacen(&held, "`REQUIRED_ON_MAIN` (seven)", 1);
    assert_eq!(
        first_differing_rules_count(&changed),
        Some(format!(
            "docs/ARCH-RULES.md section 7: the document does not read `{held}`"
        ))
    );
}

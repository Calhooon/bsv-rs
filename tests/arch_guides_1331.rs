//! The guides have a size ceiling and a reading order (#1331).
//!
//! A guide is a `CLAUDE.md` anywhere in the repository. `.github/scripts/guides_check.py`
//! holds what a guide says against the tree (every file and item it names exists, no table
//! states a line count); this test holds the guides as a set:
//!
//! - every guide and each document of `PAGES` (`docs/ARCHITECTURE.md`, the list of cross-SDK
//!   divergences `docs/DIVERGENCES.md`, the pages that hold what the root guide carried,
//!   `docs/LAYOUT.md`, `docs/CONTRACTS.md` and `docs/RULES.md`, and the glossary of the guides'
//!   terms, `docs/GLOSSARY.md`) is within its ceiling in bytes: `ROOT_CEILING` for the root
//!   guide, `RULES_CEILING` for every guide below the root (the one bound of the rules form,
//!   #1330, the script's, held equal; the script refuses a guide below the root that is not in
//!   that form), and for a page `PAGE_CEILING` or the ceiling of its row in `LARGER` with the
//!   reason it is larger. A row's ceiling stands at most `SLACK` above its file, and a row whose
//!   file is within `PAGE_CEILING` fails, so a row falls with its file; a row naming a guide
//!   fails, since no row lifts a guide;
//! - the pages `.github/scripts/guides_check.py` reads as guides (its `PAGES`) are this test's
//!   `PAGES` less `docs/ARCHITECTURE.md`, so a page added to or dropped from one list and not
//!   the other fails, naming it (#1330);
//! - the root guide opens with `## Reading order`, a list numbered from 1 with no gap whose
//!   every item opens with a code span naming a file of the tree, an item followed by the
//!   deeper guides that stand under it, each an indented `- ` line opening with a code span
//!   naming a guide of the tree;
//! - every top-level module of `src/lib.rs` has a guide at `src/<module>/CLAUDE.md` or is a
//!   row of `NO_GUIDE` with its reason (a row for a module that has a guide, or that
//!   `src/lib.rs` does not declare, fails);
//! - every module guide stands in the reading order, after the guides of the modules it may
//!   use, as `ORDER` in `tests/arch_module_graph_1331.rs` gives them;
//! - every guide of the tree stands in the reading order exactly once, and every name in it
//!   that names a guide names one the tree holds (#1330): a guide whose nearest guide above it
//!   is the root's as a numbered item, a deeper guide under the item of its nearest guide
//!   above (or after that guide under the same item), so a guide added to the tree and to no
//!   list fails.
//!
//! The guides are the repository's own: the files git lists for the checkout (a host's own
//! ignore file not read), or where git does not list them a walk that leaves out a folder
//! holding its own `.git` entry, the rule of `guides_check.py`, so a second repository a job
//! checks out inside the tree is not read.
//!
//! What it does not see, stated: whether a guide's words are true (the script holds its
//! names and the rules form's shape, a reader the rest), and the size of a document that is
//! neither a guide nor one of `PAGES`.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "arch_support/rules.rs"]
mod rules;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const GUIDE: &str = "CLAUDE.md";
const ROOT_GUIDE: &str = "CLAUDE.md";
const ARCHITECTURE: &str = "docs/ARCHITECTURE.md";
const DIVERGENCES: &str = "docs/DIVERGENCES.md";
/// The documents held to a ceiling beside the guides: the picture of the crate, the list of
/// cross-SDK divergences, the layout of the tree and the contracts, the pages that hold what
/// the root guide carried (the layout, the contracts and the rules of a change with what CI
/// runs), and the glossary of the terms the guides keep (#1330).
const PAGES: [&str; 6] = [
    ARCHITECTURE,
    DIVERGENCES,
    "docs/LAYOUT.md",
    "docs/CONTRACTS.md",
    "docs/GLOSSARY.md",
    "docs/RULES.md",
];
const LIB: &str = "src/lib.rs";
const MODULE_GRAPH: &str = "tests/arch_module_graph_1331.rs";
const READING_ORDER: &str = "## Reading order";

/// The ceiling of each document of `PAGES`, in bytes, but a row of `LARGER`.
const PAGE_CEILING: usize = 80 * 1024;

/// The ceiling of the root guide, in bytes: what every task needs (#1330).
const ROOT_CEILING: usize = 16 * 1024;

/// The ceiling of every guide below the root, in bytes, the one bound of the rules form
/// (#1330): the script's `RULES_CEILING`, held equal by
/// `the_rules_forms_ceiling_is_the_scripts_1330`.
const RULES_CEILING: usize = 6 * 1024;

/// How far a row's ceiling may stand above its file, in bytes: a file that shrinks lowers
/// its row.
const SLACK: usize = 32 * 1024;

/// The pages larger than `PAGE_CEILING`, each `(path, ceiling in bytes, reason)`. A commit
/// that takes one past its ceiling raises the ceiling beside the text it adds. A guide has no
/// row: it is held to `RULES_CEILING` or `ROOT_CEILING` alone.
const LARGER: &[(&str, usize, &str)] = &[(
    DIVERGENCES,
    // + 2,560: the row stating that no word of this crate judges a signature
    // without SIGHASH_FORKID, where the reference's and go-sdk's flag sets can,
    // and what the #417 and #654 rows say of the default's refusal.
    // + 1,024: the row stating that the streaming readers' element memory
    // bound is this crate's addition over the reference, off by default (#91).
    // + 512: what the `derive_child` row says of the cached deriver's kept
    // shared secret (#92).
    // + 2,048: the #1793 row stating that under supplied `ChainParams` an
    // unproven coin's input is judged across every protocol era its
    // proven-floor interval touches, `NotJudgedCause::CoinEraUnsettled`
    // when the eras disagree.
    428_512 + 8_192 + 2_560 + 1_024 + 512 + 2_048,
    "the list of every stated cross-SDK divergence, one row a matter",
)];

/// The top-level modules of `src/lib.rs` with no guide of their own, each `(module, reason)`.
const NO_GUIDE: &[(&str, &str)] = &[
    (
        "error",
        "the one `Error` enum, described by `src/CLAUDE.md`, the crate root's guide",
    ),
    (
        "util",
        "crate-private helpers, described by `docs/LAYOUT.md`",
    ),
    (
        "send_rule",
        "the Send rule's compile-time witnesses, described by `src/CLAUDE.md`",
    ),
    (
        "outward_client",
        "one file, the outward-request rule, described by `src/CLAUDE.md`",
    ),
    (
        "public_address",
        "one file, the public-address table, described by `src/CLAUDE.md`",
    ),
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &str) -> String {
    fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path} is unreadable: {e}"))
}

/// The folders the walk leaves aside where git does not list the tree: `SKIP_DIRS` of
/// `.github/scripts/guides_check.py`, beside every hidden folder but `.github`.
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", "artifacts"];

/// Every guide of the repository, relative and sorted.
fn guides() -> Vec<String> {
    guides_under(&root())
}

/// Every guide of the tree at `base`, relative and sorted, read by the rule of
/// `guides_check.py`'s `walk`, so the test and the script read one set of files: in a git
/// checkout whose top is `base`, the files git holds or would add (`ls-files --cached --others
/// --exclude-standard`), where another repository checked out inside the tree is listed as its
/// folder alone and none of its files is read; elsewhere every file under `base` but a skipped
/// folder's, a hidden folder's other than `.github`'s, and a folder's that holds its own `.git`
/// entry (another checkout put inside the tree, as a job's checkout of a corpus is).
fn guides_under(base: &Path) -> Vec<String> {
    guides_under_with(base, &[])
}

/// `guides_under` with `env` set for every git call, so a test can plant a host's own git
/// configuration.
fn guides_under_with(base: &Path, env: &[(&str, &Path)]) -> Vec<String> {
    let mut out = listed_files(base, env).unwrap_or_else(|| walked_files(base));
    out.retain(|path| path.rsplit('/').next() == Some(GUIDE));
    out.sort();
    out.dedup();
    out
}

/// The files git lists for the checkout at `base`, or `None` when `base` is not the top of a
/// checkout git can read.
fn listed_files(base: &Path, env: &[(&str, &Path)]) -> Option<Vec<String>> {
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(base)
            .envs(env.iter().copied())
            .args(args)
            .output()
            .ok()
            .filter(|out| out.status.success())
    };
    let top = git(&["rev-parse", "--show-toplevel"])?;
    let top = PathBuf::from(String::from_utf8(top.stdout).ok()?.trim());
    if fs::canonicalize(top).ok()? != fs::canonicalize(base).ok()? {
        return None;
    }
    // A host's own ignore file is not read, so every host lists one set.
    let listed = git(&[
        "-c",
        "core.excludesFile=/dev/null",
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
    ])?;
    Some(
        String::from_utf8_lossy(&listed.stdout)
            .split('\0')
            .filter(|name| !name.is_empty() && base.join(name).is_file())
            .map(str::to_owned)
            .collect(),
    )
}

/// Every file under `base`, relative, `SKIP_DIRS`, hidden folders but `.github` and nested
/// checkouts left aside.
fn walked_files(base: &Path) -> Vec<String> {
    fn walk(base: &Path, rel: &str, out: &mut Vec<String>) {
        let dir = if rel.is_empty() {
            base.to_path_buf()
        } else {
            base.join(rel)
        };
        let entries = fs::read_dir(&dir).unwrap_or_else(|e| panic!("{rel} is unreadable: {e}"));
        for entry in entries {
            let entry = entry.expect("a folder entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let kind = entry.file_type().expect("a file type");
            if kind.is_dir() {
                let skipped = SKIP_DIRS.contains(&name.as_str())
                    || (name.starts_with('.') && name != ".github")
                    || entry.path().join(".git").exists();
                if !skipped {
                    walk(base, &path, out);
                }
            } else if kind.is_file() {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(base, "", &mut out);
    out
}

/// Whether `path` is a guide (a `CLAUDE.md`), the root guide among them.
fn is_guide(path: &str) -> bool {
    path.rsplit('/').next() == Some(GUIDE)
}

/// The faults of the documents' sizes, `sizes` each `(path, bytes)`: the root guide held to
/// `ROOT_CEILING`, every other guide to `RULES_CEILING`, a page to `PAGE_CEILING` or its row
/// of `larger`; a row naming a guide fails.
fn ceiling_faults(sizes: &[(String, usize)], larger: &[(&str, usize, &str)]) -> Vec<String> {
    let mut faults = Vec::new();
    let held: BTreeMap<&str, usize> = sizes.iter().map(|(p, n)| (p.as_str(), *n)).collect();
    for (path, size) in sizes {
        let row = larger.iter().find(|(p, _, _)| p == path);
        let (ceiling, remedy) = if path == ROOT_GUIDE {
            (
                ROOT_CEILING,
                "the root guide holds what every task needs; the rest goes to its page",
            )
        } else if is_guide(path) {
            (RULES_CEILING, "a rule a test can hold is that test")
        } else {
            (
                row.map_or(PAGE_CEILING, |(_, c, _)| *c),
                "move what is history to the changelog, or raise its row of LARGER beside the \
                 text that needs it",
            )
        };
        if *size > ceiling {
            faults.push(format!(
                "{path}: {size} bytes, over its ceiling of {ceiling}: {remedy}"
            ));
        }
    }
    for (path, ceiling, reason) in larger {
        if reason.trim().is_empty() {
            faults.push(format!("LARGER's row for {path} carries no reason"));
        }
        if is_guide(path) {
            faults.push(format!(
                "LARGER's row for {path} names a guide, which no row lifts: remove it"
            ));
            continue;
        }
        match held.get(path) {
            None => faults.push(format!(
                "LARGER's row for {path} names no document of PAGES: remove it"
            )),
            Some(size) if *size <= PAGE_CEILING => faults.push(format!(
                "LARGER's row for {path}: {size} bytes, within the ceiling of every page \
                 ({PAGE_CEILING}): remove the row"
            )),
            Some(size) if *ceiling > size + SLACK => faults.push(format!(
                "LARGER's row for {path}: a ceiling of {ceiling} stands more than {SLACK} \
                 bytes above its {size}: lower it"
            )),
            Some(_) => {}
        }
    }
    faults
}

/// An item of the reading order: the file it names and the deeper guides under it, in order.
#[derive(Debug, PartialEq, Eq)]
struct Item {
    file: String,
    deeper: Vec<String>,
}

/// The file each numbered item of the reading order names, in order.
fn item_files(order: &[Item]) -> Vec<String> {
    order.iter().map(|item| item.file.clone()).collect()
}

/// The name a line's leading code span holds, if the line opens with one.
fn leading_span(rest: &str) -> Option<String> {
    rest.strip_prefix('`')
        .and_then(|tail| tail.split_once('`'))
        .map(|(span, _)| span.to_string())
}

/// The reading order of the root guide, as its items with the deeper guides under each, or
/// the faults found. A deeper guide is an indented `- ` line under its item.
fn reading_order(text: &str, exists: &dyn Fn(&str) -> bool) -> Result<Vec<Item>, Vec<String>> {
    let mut faults = Vec::new();
    let mut lines = text.lines().enumerate();
    let opened = lines.by_ref().find(|(_, line)| line.starts_with("## "));
    match opened {
        Some((_, line)) if line.trim_end() == READING_ORDER => {}
        Some((number, line)) => {
            return Err(vec![format!(
                "{ROOT_GUIDE}:{}: the guide's first section is `{line}`; it opens with \
                 `{READING_ORDER}`",
                number + 1
            )])
        }
        None => return Err(vec![format!("{ROOT_GUIDE}: no `{READING_ORDER}` section")]),
    }
    let mut files: Vec<Item> = Vec::new();
    for (number, line) in lines {
        if line.starts_with("## ") {
            break;
        }
        if line.starts_with(' ') {
            if let Some(rest) = line.trim_start().strip_prefix("- ") {
                let at = number + 1;
                match (files.last_mut(), leading_span(rest)) {
                    (None, _) => faults.push(format!(
                        "{ROOT_GUIDE}:{at}: a deeper guide before the first numbered item"
                    )),
                    (Some(_), None) => faults.push(format!(
                        "{ROOT_GUIDE}:{at}: the deeper guide opens with no code span naming it"
                    )),
                    (Some(item), Some(file)) => {
                        if !exists(&file) {
                            faults.push(format!(
                                "{ROOT_GUIDE}:{at}: `{file}` is no file of the tree"
                            ));
                        }
                        item.deeper.push(file);
                    }
                }
                continue;
            }
        }
        let Some((digits, rest)) = line.split_once(". ") else {
            continue;
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let at = number + 1;
        let expected = files.len() + 1;
        if digits.parse::<usize>().ok() != Some(expected) {
            faults.push(format!(
                "{ROOT_GUIDE}:{at}: item `{digits}.` where the list's next number is {expected}"
            ));
        }
        let file = match leading_span(rest) {
            Some(file) if exists(&file) => file,
            Some(file) => {
                faults.push(format!(
                    "{ROOT_GUIDE}:{at}: `{file}` is no file of the tree"
                ));
                file
            }
            None => {
                faults.push(format!(
                    "{ROOT_GUIDE}:{at}: the item opens with no code span naming its file"
                ));
                String::new()
            }
        };
        files.push(Item {
            file,
            deeper: Vec::new(),
        });
    }
    if files.is_empty() {
        faults.push(format!(
            "{ROOT_GUIDE}: `{READING_ORDER}` holds no numbered item"
        ));
    }
    if faults.is_empty() {
        Ok(files)
    } else {
        Err(faults)
    }
}

/// The top-level modules `src/lib.rs` declares (`mod name;` at the start of a line, any
/// visibility).
fn lib_modules(lib: &str) -> BTreeSet<String> {
    lib.lines()
        .filter_map(|line| {
            let rest = line
                .strip_prefix("pub mod ")
                .or_else(|| line.strip_prefix("pub(crate) mod "))
                .or_else(|| line.strip_prefix("mod "))?;
            let name = rest.strip_suffix(';')?;
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                .then(|| name.to_string())
        })
        .collect()
}

/// `ORDER` of the module graph's test: each module with the modules it may use.
fn module_order(source: &str) -> BTreeMap<String, BTreeSet<String>> {
    let start = source
        .find("const ORDER: &[(&str, &[&str])] = &[")
        .expect("the module graph's test holds `ORDER`");
    let body = &source[start..];
    let end = body.find("\n];").expect("`ORDER` closes");
    let body = &body[..end];
    let body = &body[body.find("= &[").expect("`ORDER` opens") + 4..];
    // A string outside a module's `&[ .. ]` is the module's name; one inside is a use.
    let mut order: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut in_list = false;
    let mut rest = body;
    while let Some(at) = rest.find(['"', '[', ']']) {
        let mark = rest.as_bytes()[at];
        rest = &rest[at + 1..];
        match mark {
            b'[' => in_list = true,
            b']' => in_list = false,
            _ => {
                let (text, tail) = rest.split_once('"').expect("a string closes");
                rest = tail;
                if in_list {
                    let name = current.clone().expect("a use follows its module's name");
                    order.entry(name).or_default().insert(text.to_string());
                } else {
                    order.insert(text.to_string(), BTreeSet::new());
                    current = Some(text.to_string());
                }
            }
        }
    }
    order
}

/// The faults of the module guides: each in the reading order, after the guides of the
/// modules it may use; each module without a guide a row of `NO_GUIDE`.
fn module_faults(
    modules: &BTreeSet<String>,
    has_guide: &dyn Fn(&str) -> bool,
    order: &BTreeMap<String, BTreeSet<String>>,
    reading: &[String],
    no_guide: &[(&str, &str)],
) -> Vec<String> {
    let mut faults = Vec::new();
    let place = |module: &str| {
        let guide = format!("src/{module}/{GUIDE}");
        reading.iter().position(|f| *f == guide)
    };
    for module in modules {
        let row = no_guide.iter().find(|(m, _)| m == module);
        let guide = format!("src/{module}/{GUIDE}");
        match (has_guide(module), row) {
            (true, Some(_)) => faults.push(format!(
                "NO_GUIDE's row for `{module}`: the module has {guide}: remove the row"
            )),
            (false, None) => faults.push(format!(
                "module `{module}` of {LIB} has no guide: write {guide} and put it in the \
                 reading order, or make it a row of NO_GUIDE with its reason"
            )),
            (false, Some((_, reason))) if reason.trim().is_empty() => {
                faults.push(format!("NO_GUIDE's row for `{module}` carries no reason"));
            }
            _ => {}
        }
        if !has_guide(module) {
            continue;
        }
        let Some(at) = place(module) else {
            faults.push(format!(
                "{guide} is not in the reading order of {ROOT_GUIDE}: add it after the guides \
                 of the modules `{module}` may use"
            ));
            continue;
        };
        let Some(uses) = order.get(module) else {
            faults.push(format!(
                "module `{module}` has a guide and no place in ORDER of {MODULE_GRAPH}"
            ));
            continue;
        };
        for used in uses {
            if let Some(below) = place(used) {
                if below > at {
                    faults.push(format!(
                        "the reading order puts {guide} (item {}) before src/{used}/{GUIDE} \
                         (item {}), a module it uses",
                        at + 1,
                        below + 1
                    ));
                }
            }
        }
    }
    for (module, _) in no_guide {
        if !modules.contains(*module) {
            faults.push(format!(
                "NO_GUIDE's row for `{module}` names no module of {LIB}: remove it"
            ));
        }
    }
    faults
}

/// The folder of a relative path (`""` at the root).
fn folder(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// The nearest guide in a folder above `guide`, the root's when no other stands between.
fn nearest_guide(held: &BTreeSet<&str>, guide: &str) -> String {
    let mut dir = folder(folder(guide));
    loop {
        if dir.is_empty() {
            return ROOT_GUIDE.to_string();
        }
        let candidate = format!("{dir}/{GUIDE}");
        if held.contains(candidate.as_str()) {
            return candidate;
        }
        dir = folder(dir);
    }
}

/// The guides whose child guides are numbered items of the reading order: the root's, and the
/// crate root's, whose every module guide is an item of its own placed by the module order.
/// Every other guide's children stand under its item.
const ITEM_PARENTS: [&str; 2] = [ROOT_GUIDE, "src/CLAUDE.md"];

/// Whether a name of the reading order names a guide (a file named `CLAUDE.md`).
fn names_a_guide(name: &str) -> bool {
    name == GUIDE || name.ends_with(&format!("/{GUIDE}"))
}

/// The faults of the reading order against the guides of the tree (#1330): every guide stands
/// in it exactly once, a guide whose nearest guide above is one of `ITEM_PARENTS` as a numbered
/// item after that guide's item, and any other under the item that names its nearest guide
/// above (as the item or a deeper guide before it); every name of a guide in the order, and every deeper name, is a guide of the
/// tree. A deeper guide is found by its folder, so a guide added to the tree and to no list
/// fails.
fn naming_faults(guides: &[String], order: &[Item]) -> Vec<String> {
    let held: BTreeSet<&str> = guides.iter().map(String::as_str).collect();
    let mut faults = Vec::new();
    // Each name of the order with the number of its item and whether it stands under it.
    let mut named: Vec<(&str, usize, bool)> = Vec::new();
    for (index, item) in order.iter().enumerate() {
        named.push((item.file.as_str(), index + 1, false));
        named.extend(item.deeper.iter().map(|d| (d.as_str(), index + 1, true)));
    }
    for (name, at, deeper) in &named {
        if (*deeper || names_a_guide(name)) && !held.contains(name) {
            faults.push(format!(
                "`{name}` (item {at} of the reading order of {ROOT_GUIDE}) is no guide of the tree"
            ));
        }
    }
    for guide in guides {
        if guide == ROOT_GUIDE {
            continue;
        }
        let parent = nearest_guide(&held, guide);
        let places: Vec<&(&str, usize, bool)> =
            named.iter().filter(|(name, _, _)| name == guide).collect();
        let place = match places.as_slice() {
            [] if parent == ROOT_GUIDE => {
                faults.push(format!(
                    "{guide} is named by no guide: name it in the reading order of {ROOT_GUIDE}"
                ));
                continue;
            }
            [] => {
                faults.push(format!(
                    "{guide} is named by no guide: name it in the reading order of {ROOT_GUIDE} \
                     under the item of {parent}"
                ));
                continue;
            }
            [one] => *one,
            many => {
                faults.push(format!(
                    "{guide} stands {} times in the reading order of {ROOT_GUIDE}: name it once",
                    many.len()
                ));
                continue;
            }
        };
        let (_, at, deeper) = *place;
        if ITEM_PARENTS.contains(&parent.as_str()) {
            let parent_at = named
                .iter()
                .find(|(name, _, under)| *name == parent && !under)
                .map(|(_, n, _)| *n);
            if deeper {
                faults.push(format!(
                    "{guide} stands under item {at}; its nearest guide above is {parent}: make \
                     it a numbered item"
                ));
            } else if parent != ROOT_GUIDE && parent_at.is_none_or(|n| n >= at) {
                faults.push(format!(
                    "{guide} (item {at}) stands before the item of {parent}, its nearest guide \
                     above"
                ));
            }
            continue;
        }
        let parent_before = order.get(at - 1).is_some_and(|item| {
            let before = item.deeper.iter().take_while(|d| *d != guide);
            item.file == parent || before.into_iter().any(|d| *d == parent)
        });
        if !deeper || !parent_before {
            faults.push(format!(
                "{guide} stands at item {at}; it stands under the item of {parent}, its nearest \
                 guide above, after that guide"
            ));
        }
    }
    faults
}

fn tree_reading_order() -> Vec<Item> {
    let exists = |path: &str| !path.is_empty() && root().join(path).is_file();
    reading_order(&read(ROOT_GUIDE), &exists)
        .unwrap_or_else(|faults| panic!("the reading order:\n{}", faults.join("\n")))
}

fn report(faults: &[String]) {
    assert!(faults.is_empty(), "\n{}", faults.join("\n"));
}

#[test]
fn every_guide_is_within_its_ceiling_1331() {
    let mut documents = guides();
    documents.extend(PAGES.map(str::to_string));
    let sizes: Vec<(String, usize)> = documents
        .into_iter()
        .map(|path| {
            let size = read(&path).len();
            (path, size)
        })
        .collect();
    report(&ceiling_faults(&sizes, LARGER));
}

/// The pages that hold text the root guide carried under `## Layout` and `## The contracts`:
/// the root guide names each page and holds none of its rows (#1330).
const MOVED: [&str; 2] = ["docs/LAYOUT.md", "docs/CONTRACTS.md"];

/// What is wrong with the root guide `guide` against `pages`, each `(page, its text)`: a page
/// it does not name in a code span, or a row of the page (a table row or a list row that opens
/// with a code span) standing in the root guide, as a rebase of a change older than the move
/// can put one back.
fn moved_section_faults(guide: &str, pages: &[(&str, String)]) -> Vec<String> {
    let mut faults = Vec::new();
    let held: BTreeSet<&str> = guide.lines().map(str::trim).collect();
    for (page, text) in pages {
        if !guide.contains(&format!("`{page}`")) {
            faults.push(format!("the root guide does not name `{page}`"));
        }
        for row in text
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("| `") || l.starts_with("- `"))
        {
            if held.contains(row) {
                let opening: String = row.chars().take(60).collect();
                faults.push(format!(
                    "the root guide holds {opening:?}, a row of `{page}`: its place is that page"
                ));
            }
        }
    }
    faults
}

fn moved_pages() -> Vec<(&'static str, String)> {
    MOVED.iter().map(|page| (*page, read(page))).collect()
}

#[test]
fn the_root_guide_names_the_pages_of_its_moved_sections_and_holds_none_of_their_text() {
    let guide = read(ROOT_GUIDE);
    let pages = moved_pages();
    assert_eq!(moved_section_faults(&guide, &pages), Vec::<String>::new());
    let layout = read("docs/LAYOUT.md");
    let row = layout
        .lines()
        .find(|l| l.starts_with("| `src/lib.rs`"))
        .expect("the layout holds the crate root's row");
    let back = format!("{guide}\n## Layout\n\n{row}\n");
    let found = moved_section_faults(&back, &pages);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("a row of `docs/LAYOUT.md`"), "{found:?}");
    let contract = read("docs/CONTRACTS.md")
        .lines()
        .find(|l| l.starts_with("- `Spend` = "))
        .expect("the contracts in short hold the evaluator's contract")
        .to_string();
    let back = format!("{guide}\n   {contract}\n");
    let found = moved_section_faults(&back, &pages);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("a row of `docs/CONTRACTS.md`"),
        "{found:?}"
    );
    for page in MOVED {
        let unnamed = guide.replace(&format!("`{page}`"), "the page");
        let found = moved_section_faults(&unnamed, &pages);
        assert_eq!(
            found,
            vec![format!("the root guide does not name `{page}`")],
            "{page}"
        );
    }
}

#[test]
fn the_root_guide_opens_with_a_numbered_reading_order_1331() {
    let order = item_files(&tree_reading_order());
    assert!(order.contains(&ROOT_GUIDE.to_string()));
}

#[test]
fn every_module_has_a_guide_in_the_reading_order_or_a_row_1331() {
    let modules = lib_modules(&read(LIB));
    assert!(modules.contains("primitives") && modules.contains("identity"));
    let has_guide = |module: &str| root().join(format!("src/{module}/{GUIDE}")).is_file();
    let order = module_order(&read(MODULE_GRAPH));
    report(&module_faults(
        &modules,
        &has_guide,
        &order,
        &item_files(&tree_reading_order()),
        NO_GUIDE,
    ));
}

#[test]
fn every_guide_stands_in_the_reading_order_once_beside_its_parent_1330() {
    let guides = guides();
    assert!(guides.len() > 20, "the walk found {} guides", guides.len());
    report(&naming_faults(&guides, &tree_reading_order()));
}

#[test]
fn the_module_order_is_read_from_the_module_graph_1331() {
    let order = module_order(&read(MODULE_GRAPH));
    assert_eq!(order.get("primitives"), Some(&BTreeSet::new()));
    assert!(order["identity"].contains("auth") && order["identity"].contains("overlay"));
    for module in lib_modules(&read(LIB)) {
        let named_helper = NO_GUIDE.iter().any(|(m, _)| *m == module);
        assert!(
            order.contains_key(&module) || named_helper,
            "{module} is in neither ORDER nor NO_GUIDE"
        );
    }
}

// Planted faults: each rule red on a fault of its own.

fn sizes(rows: &[(&str, usize)]) -> Vec<(String, usize)> {
    rows.iter().map(|(p, n)| ((*p).to_string(), *n)).collect()
}

#[test]
fn a_guide_below_the_root_past_the_one_bound_fails_and_no_row_lifts_it_1330() {
    for guide in ["src/a/CLAUDE.md", "src/a/b/CLAUDE.md", "tests/CLAUDE.md"] {
        assert_eq!(
            ceiling_faults(&sizes(&[(guide, RULES_CEILING)]), &[]),
            <[String; 0]>::default()
        );
        let over = ceiling_faults(&sizes(&[(guide, RULES_CEILING + 1)]), &[]);
        assert_eq!(
            over,
            [format!(
                "{guide}: 6145 bytes, over its ceiling of 6144: a rule a test can hold is that test"
            )]
        );
        // a row of LARGER lifts no guide, and is itself refused
        let row = [(guide, 200_000, "a reason")];
        let lifted = ceiling_faults(&sizes(&[(guide, 7_000)]), &row);
        assert_eq!(lifted.len(), 2, "{lifted:?}");
        assert!(lifted[0].contains("over its ceiling of 6144"), "{lifted:?}");
        assert_eq!(
            lifted[1],
            format!("LARGER's row for {guide} names a guide, which no row lifts: remove it")
        );
        let small = ceiling_faults(&sizes(&[(guide, 3_000)]), &row);
        assert_eq!(small.len(), 1, "{small:?}");
        assert!(small[0].contains("names a guide"), "{small:?}");
    }
}

#[test]
fn the_root_guide_past_its_ceiling_fails_1330() {
    let root = |n| sizes(&[(ROOT_GUIDE, n)]);
    assert_eq!(
        ceiling_faults(&root(ROOT_CEILING), &[]),
        <[String; 0]>::default()
    );
    let over = ceiling_faults(&root(ROOT_CEILING + 1), &[]);
    assert_eq!(over.len(), 1, "{over:?}");
    assert!(
        over[0].starts_with("CLAUDE.md: 16385 bytes, over its ceiling of 16384"),
        "{over:?}"
    );
    // the root guide is not lifted by a row, and the row is refused
    let row = [(ROOT_GUIDE, 100_000, "a reason")];
    let lifted = ceiling_faults(&root(ROOT_CEILING + 1), &row);
    assert_eq!(lifted.len(), 2, "{lifted:?}");
    assert!(
        lifted[0].contains("over its ceiling of 16384"),
        "{lifted:?}"
    );
    assert!(lifted[1].contains("names a guide"), "{lifted:?}");
}

/// The value of the script's `RULES_CEILING = <a> * <b> ...` line, or `None`.
fn script_rules_ceiling(script: &str) -> Option<usize> {
    let line = script
        .lines()
        .find_map(|l| l.strip_prefix("RULES_CEILING = "))?;
    line.split('*')
        .map(|n| n.trim().replace('_', "").parse::<usize>().ok())
        .product()
}

#[test]
fn the_rules_forms_ceiling_is_the_scripts_1330() {
    let script = read(".github/scripts/guides_check.py");
    assert_eq!(script_rules_ceiling(&script), Some(RULES_CEILING));
    assert!(
        script.contains("RULES_HEADING = \"# Rules\""),
        "the script's first line"
    );
    let moved = script.replacen("RULES_CEILING = 6 * 1024", "RULES_CEILING = 8 * 1024", 1);
    assert_eq!(script_rules_ceiling(&moved), Some(8 * 1024));
    let gone = script.replacen("RULES_CEILING = 6 * 1024", "", 1);
    assert_eq!(script_rules_ceiling(&gone), None);
}

#[test]
fn a_page_past_its_ceiling_fails_naming_it_1331() {
    let faults = ceiling_faults(&sizes(&[("docs/A.md", PAGE_CEILING + 1)]), &[]);
    assert_eq!(faults.len(), 1, "{faults:?}");
    assert!(faults[0].starts_with("docs/A.md: "), "{faults:?}");
    assert_eq!(
        ceiling_faults(&sizes(&[("docs/A.md", PAGE_CEILING)]), &[]),
        <[String; 0]>::default()
    );
    let row = [("docs/BIG.md", 100_000, "a reason")];
    assert_eq!(
        ceiling_faults(&sizes(&[("docs/BIG.md", 100_000)]), &row),
        <[String; 0]>::default()
    );
    let over = ceiling_faults(&sizes(&[("docs/BIG.md", 100_001)]), &row);
    assert!(over[0].contains("over its ceiling of 100000"), "{over:?}");
}

#[test]
fn a_stale_or_loose_row_of_larger_fails_1331() {
    let gone = ceiling_faults(&[], &[("docs/GONE.md", 100_000, "a reason")]);
    assert!(gone[0].contains("names no document"), "{gone:?}");
    let small = ceiling_faults(
        &sizes(&[("docs/S.md", 1_000)]),
        &[("docs/S.md", 100_000, "a reason")],
    );
    assert!(small[0].contains("remove the row"), "{small:?}");
    let loose = ceiling_faults(
        &sizes(&[("docs/L.md", 90_000)]),
        &[("docs/L.md", 90_000 + SLACK + 1, "a reason")],
    );
    assert!(loose[0].contains("lower it"), "{loose:?}");
    let bare = ceiling_faults(
        &sizes(&[("docs/B.md", 90_000)]),
        &[("docs/B.md", 90_000, " ")],
    );
    assert!(bare[0].contains("no reason"), "{bare:?}");
}

const ORDERED: &str = "# T\n\nintro\n\n## Reading order\n\nprose\n\n1. `a.md`: one.\n2. `CLAUDE.md`: two.\n   - `b/CLAUDE.md`: deeper.\n\n## Next\n\n3. `x.md`\n   - `y.md`\n";

fn every_file(path: &str) -> bool {
    !path.is_empty()
}

#[test]
fn a_reading_order_is_read_to_its_section_end_1331() {
    assert_eq!(
        reading_order(ORDERED, &every_file),
        Ok(vec![
            Item {
                file: "a.md".to_string(),
                deeper: Vec::new(),
            },
            Item {
                file: "CLAUDE.md".to_string(),
                deeper: files(&["b/CLAUDE.md"]),
            },
        ])
    );
}

#[test]
fn a_guide_without_a_reading_order_at_its_top_fails_1331() {
    let later = ORDERED.replace("## Reading order", "## Rules\n\n## Reading order");
    let faults = reading_order(&later, &every_file).expect_err("a later section");
    assert!(
        faults[0].contains("first section is `## Rules`"),
        "{faults:?}"
    );
    let none = reading_order("# T\n\nno sections\n", &every_file).expect_err("none");
    assert!(none[0].contains("no `## Reading order`"), "{none:?}");
    let empty = reading_order("## Reading order\n\nprose\n", &every_file).expect_err("empty");
    assert!(empty[0].contains("no numbered item"), "{empty:?}");
}

#[test]
fn a_gap_a_bare_item_or_a_missing_file_in_the_order_fails_1331() {
    let gap = ORDERED.replace("2. `CLAUDE.md`", "3. `CLAUDE.md`");
    let faults = reading_order(&gap, &every_file).expect_err("a gap");
    assert!(
        faults[0].contains("item `3.` where the list's next number is 2"),
        "{faults:?}"
    );
    let bare = ORDERED.replace("2. `CLAUDE.md`: two.", "2. CLAUDE.md, two.");
    let faults = reading_order(&bare, &every_file).expect_err("a bare item");
    assert!(faults[0].contains("no code span"), "{faults:?}");
    let only_claude = |path: &str| path == "CLAUDE.md";
    let faults = reading_order(ORDERED, &only_claude).expect_err("a missing file");
    assert!(
        faults[0].contains("`a.md` is no file of the tree"),
        "{faults:?}"
    );
}

fn planted_order() -> BTreeMap<String, BTreeSet<String>> {
    module_order(
        "const ORDER: &[(&str, &[&str])] = &[\n    (\"util\", &[]),\n    (\"low\", &[]),\n    \
         (\n        \"high\",\n        &[\"low\"],\n    ),\n];\n",
    )
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

fn files(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn the_module_order_is_parsed_with_each_modules_uses_1331() {
    let order = planted_order();
    assert_eq!(order["util"], BTreeSet::new());
    assert_eq!(order["high"], names(&["low"]));
}

#[test]
fn a_module_without_a_guide_or_a_row_fails_1331() {
    let has = |m: &str| m != "util";
    let reading = files(&["src/low/CLAUDE.md", "src/high/CLAUDE.md"]);
    let modules = names(&["util", "low", "high"]);
    let ok = module_faults(
        &modules,
        &has,
        &planted_order(),
        &reading,
        &[("util", "a helper")],
    );
    assert!(ok.is_empty(), "{ok:?}");
    let faults = module_faults(&modules, &has, &planted_order(), &reading, &[]);
    assert!(
        faults[0].contains("module `util` of src/lib.rs has no guide"),
        "{faults:?}"
    );
    let stale = module_faults(
        &modules,
        &has,
        &planted_order(),
        &reading,
        &[
            ("util", "a helper"),
            ("low", "a reason"),
            ("gone", "a reason"),
        ],
    );
    assert!(
        stale.iter().any(|f| f.contains("`low`: the module has")),
        "{stale:?}"
    );
    assert!(
        stale.iter().any(|f| f.contains("`gone` names no module")),
        "{stale:?}"
    );
}

#[test]
fn a_module_guide_out_of_the_order_or_before_its_uses_fails_1331() {
    let has = |m: &str| m != "util";
    let modules = names(&["util", "low", "high"]);
    let rows = [("util", "a helper")];
    let absent = files(&["src/low/CLAUDE.md"]);
    let faults = module_faults(&modules, &has, &planted_order(), &absent, &rows);
    assert!(
        faults[0].contains("src/high/CLAUDE.md is not in the reading order"),
        "{faults:?}"
    );
    let reversed = files(&["src/high/CLAUDE.md", "src/low/CLAUDE.md"]);
    let faults = module_faults(&modules, &has, &planted_order(), &reversed, &rows);
    assert!(
        faults[0].contains("puts src/high/CLAUDE.md (item 1) before src/low/CLAUDE.md (item 2)"),
        "{faults:?}"
    );
    let unordered = names(&["util", "low", "high", "loose"]);
    let reading = files(&[
        "src/low/CLAUDE.md",
        "src/high/CLAUDE.md",
        "src/loose/CLAUDE.md",
    ]);
    let faults = module_faults(&unordered, &has, &planted_order(), &reading, &rows);
    assert!(
        faults[0].contains("`loose` has a guide and no place in ORDER"),
        "{faults:?}"
    );
}

/// The planted tree of the naming tests: two guides under the root alone, a deeper one and
/// one deeper still.
fn planted_guides() -> Vec<String> {
    files(&[
        "CLAUDE.md",
        "src/CLAUDE.md",
        "src/a/CLAUDE.md",
        "src/a/deep/inner/CLAUDE.md",
        "tests/CLAUDE.md",
        "fuzz/fuzz_targets/CLAUDE.md",
    ])
}

/// The planted root guide's reading order, each deeper guide under its parent.
const PLANTED_ORDER: &str = "## Reading order\n\n1. `CLAUDE.md`: this.\n2. `src/CLAUDE.md`: \
     the root.\n3. `src/a/CLAUDE.md`: a.\n   - `src/a/deep/inner/CLAUDE.md`: inner.\n4. \
     `tests/CLAUDE.md`: tests.\n5. `fuzz/fuzz_targets/CLAUDE.md`: fuzz.\n";

/// The naming faults of the planted guides against a planted order (every name a file).
fn planted_faults(guides: &[String], text: &str) -> Vec<String> {
    let order = reading_order(text, &every_file).expect("the planted order reads");
    naming_faults(guides, &order)
}

#[test]
fn a_guide_under_the_root_alone_out_of_the_reading_order_fails_1331() {
    let guides = planted_guides();
    assert_eq!(
        planted_faults(&guides, PLANTED_ORDER),
        <[String; 0]>::default()
    );
    let short = "## Reading order\n\n1. `CLAUDE.md`\n2. `src/CLAUDE.md`\n3. `src/a/CLAUDE.md`\n   \
                 - `src/a/deep/inner/CLAUDE.md`\n";
    assert_eq!(
        planted_faults(&guides, short),
        vec![
            "tests/CLAUDE.md is named by no guide: name it in the reading order of CLAUDE.md"
                .to_string(),
            "fuzz/fuzz_targets/CLAUDE.md is named by no guide: name it in the reading order of \
             CLAUDE.md"
                .to_string(),
        ]
    );
}

#[test]
fn a_deeper_guide_out_of_the_reading_order_fails_1330() {
    let without = PLANTED_ORDER.replace("   - `src/a/deep/inner/CLAUDE.md`: inner.\n", "");
    assert_eq!(
        planted_faults(&planted_guides(), &without),
        vec![
            "src/a/deep/inner/CLAUDE.md is named by no guide: name it in the reading order of \
             CLAUDE.md under the item of src/a/CLAUDE.md"
                .to_string()
        ]
    );
}

#[test]
fn a_new_deeper_guide_in_the_tree_and_not_in_the_order_fails_1330() {
    let mut guides = planted_guides();
    guides.push("tests/new/CLAUDE.md".to_string());
    assert_eq!(
        planted_faults(&guides, PLANTED_ORDER),
        vec![
            "tests/new/CLAUDE.md is named by no guide: name it in the reading order of CLAUDE.md \
             under the item of tests/CLAUDE.md"
                .to_string()
        ]
    );
}

#[test]
fn a_guide_named_twice_fails_1330() {
    let twice = PLANTED_ORDER.replace(
        "5. `fuzz/fuzz_targets/CLAUDE.md`: fuzz.\n",
        "5. `fuzz/fuzz_targets/CLAUDE.md`: fuzz.\n   - `src/a/deep/inner/CLAUDE.md`: again.\n",
    );
    assert_eq!(
        planted_faults(&planted_guides(), &twice),
        vec![
            "src/a/deep/inner/CLAUDE.md stands 2 times in the reading order of CLAUDE.md: name \
             it once"
                .to_string()
        ]
    );
    let item_twice = PLANTED_ORDER.replace("5. `fuzz", "5. `tests/CLAUDE.md`\n6. `fuzz");
    assert_eq!(
        planted_faults(&planted_guides(), &item_twice),
        vec![
            "tests/CLAUDE.md stands 2 times in the reading order of CLAUDE.md: name it once"
                .to_string()
        ]
    );
}

#[test]
fn a_name_in_the_order_that_is_no_guide_fails_1330() {
    let missing = PLANTED_ORDER.replace("inner.\n", "inner.\n   - `src/a/gone/CLAUDE.md`: gone.\n");
    let only_planted = |path: &str| planted_guides().iter().any(|g| g == path);
    let faults = reading_order(&missing, &only_planted).expect_err("a missing deeper file");
    assert_eq!(
        faults,
        vec!["CLAUDE.md:7: `src/a/gone/CLAUDE.md` is no file of the tree".to_string()]
    );
    // A file that is there but no guide of the tree (another spelling of a guide, a page put
    // as a deeper guide) is refused by the set the walk found, not by the disk.
    let spelled = PLANTED_ORDER.replace("- `src/a/deep", "- `./src/a/deep");
    assert_eq!(
        planted_faults(&planted_guides(), &spelled),
        vec![
            "`./src/a/deep/inner/CLAUDE.md` (item 3 of the reading order of CLAUDE.md) is no \
             guide of the tree"
                .to_string(),
            "src/a/deep/inner/CLAUDE.md is named by no guide: name it in the reading order of \
             CLAUDE.md under the item of src/a/CLAUDE.md"
                .to_string(),
        ]
    );
    let page = PLANTED_ORDER.replace("inner.\n", "inner.\n   - `README.md`: a page.\n");
    assert_eq!(
        planted_faults(&planted_guides(), &page),
        vec![
            "`README.md` (item 3 of the reading order of CLAUDE.md) is no guide of the tree"
                .to_string()
        ]
    );
}

#[test]
fn a_guide_beside_the_wrong_item_fails_1330() {
    let moved = PLANTED_ORDER
        .replace("   - `src/a/deep/inner/CLAUDE.md`: inner.\n", "")
        .replace(
            "tests.\n",
            "tests.\n   - `src/a/deep/inner/CLAUDE.md`: inner.\n",
        );
    assert_eq!(
        planted_faults(&planted_guides(), &moved),
        vec![
            "src/a/deep/inner/CLAUDE.md stands at item 4; it stands under the item of \
             src/a/CLAUDE.md, its nearest guide above, after that guide"
                .to_string()
        ]
    );
    let numbered = "## Reading order\n\n1. `CLAUDE.md`\n   - `src/CLAUDE.md`\n2. \
                    `src/a/CLAUDE.md`\n3. `src/a/deep/inner/CLAUDE.md`\n4. `tests/CLAUDE.md`\n5. \
                    `fuzz/fuzz_targets/CLAUDE.md`\n";
    assert_eq!(
        planted_faults(&planted_guides(), numbered),
        vec![
            "src/CLAUDE.md stands under item 1; its nearest guide above is CLAUDE.md: make it a \
             numbered item"
                .to_string(),
            "src/a/CLAUDE.md (item 2) stands before the item of src/CLAUDE.md, its nearest \
             guide above"
                .to_string(),
            "src/a/deep/inner/CLAUDE.md stands at item 3; it stands under the item of \
             src/a/CLAUDE.md, its nearest guide above, after that guide"
                .to_string(),
        ]
    );
}

#[test]
fn a_deeper_line_with_no_span_or_before_any_item_fails_1330() {
    let bare = PLANTED_ORDER.replace("- `src/a/deep/inner/CLAUDE.md`: inner.", "- inner");
    let faults = reading_order(&bare, &every_file).expect_err("a bare deeper line");
    assert!(
        faults[0].contains("opens with no code span naming it"),
        "{faults:?}"
    );
    let early = PLANTED_ORDER.replace("1. `CLAUDE.md`", "   - `src/a/CLAUDE.md`\n1. `CLAUDE.md`");
    let faults = reading_order(&early, &every_file).expect_err("a deeper line first");
    assert!(
        faults[0].contains("before the first numbered item"),
        "{faults:?}"
    );
}

/// A scratch tree under the system's temporary folder, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("bsv-rs-guides-{tag}-{}", std::process::id()));
        drop(fs::remove_dir_all(&path));
        for (rel, body) in [
            ("CLAUDE.md", "the root"),
            ("src/CLAUDE.md", "a module"),
            (".github/CLAUDE.md", "a workflow guide"),
            ("target/CLAUDE.md", "build output"),
            ("ts-stack/CLAUDE.md", "another repository's guide"),
            ("ts-stack/docs/CLAUDE.md", "another repository's guide"),
        ] {
            let file = path.join(rel);
            fs::create_dir_all(file.parent().expect("a folder")).expect("a scratch folder");
            fs::write(file, body).expect("a scratch file");
        }
        Self(path)
    }

    fn git(&self, dir: &str, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(self.0.join(dir))
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .args(["-c", "init.defaultBranch=main"])
            .args(args)
            .output()
            .expect("git runs");
        assert!(out.status.success(), "git {args:?} in {dir}: {out:?}");
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

const SCRATCH_GUIDES: &[&str] = &[".github/CLAUDE.md", "CLAUDE.md", "src/CLAUDE.md"];

#[test]
fn a_nested_checkout_is_no_part_of_the_walked_tree_1331() {
    let tree = Scratch::new("walked");
    fs::create_dir_all(tree.0.join("ts-stack/.git")).expect("a nested checkout's entry");
    assert_eq!(guides_under(&tree.0), SCRATCH_GUIDES);
}

#[test]
fn a_nested_checkout_is_no_part_of_the_listed_tree_1331() {
    let tree = Scratch::new("listed");
    tree.git("", &["init", "-q"]);
    tree.git("ts-stack", &["init", "-q"]);
    fs::write(tree.0.join(".gitignore"), "/target/\n").expect("an ignore file");
    assert_eq!(guides_under(&tree.0), SCRATCH_GUIDES);
}

#[test]
fn a_hosts_own_ignore_file_is_not_read_1331() {
    let tree = Scratch::new("global");
    tree.git("", &["init", "-q"]);
    tree.git("ts-stack", &["init", "-q"]);
    fs::write(tree.0.join(".gitignore"), "/target/\n").expect("an ignore file");
    let host = Scratch::new("global-host");
    let ignore = host.0.join("ignore");
    let config = host.0.join("gitconfig");
    fs::write(&ignore, "src/\n").expect("a host's ignore file");
    fs::write(
        &config,
        format!("[core]\n\texcludesFile = {}\n", ignore.display()).replace('\\', "/"),
    )
    .expect("a host's git configuration");
    assert_eq!(
        guides_under_with(&tree.0, &[("GIT_CONFIG_GLOBAL", &config)]),
        SCRATCH_GUIDES
    );
}

/// The pages `guides_check.py` reads as guides, each its path: the names of its `PAGES` tuple,
/// each read from that name's `NAME = "path"` line of `script`, or a fault naming what is
/// missing.
fn script_pages(script: &str) -> Result<Vec<String>, String> {
    let line = script
        .lines()
        .find(|l| l.starts_with("PAGES = ("))
        .ok_or("the script has no `PAGES = (` line")?;
    let names = line
        .trim_start_matches("PAGES = (")
        .trim_end_matches(')')
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty());
    names
        .map(|name| {
            let prefix = format!("{name} = \"");
            script
                .lines()
                .find_map(|l| l.strip_prefix(&prefix)?.strip_suffix('"'))
                .map(str::to_string)
                .ok_or_else(|| format!("the script's `PAGES` names `{name}`, which no line sets"))
        })
        .collect()
}

/// What differs between the pages the script reads as guides and `pages`, the documents
/// this test holds to a ceiling (less `docs/ARCHITECTURE.md`, held here alone).
fn page_faults(script: &str, pages: &[&str]) -> Vec<String> {
    let read = match script_pages(script) {
        Ok(read) => read,
        Err(fault) => return vec![fault],
    };
    let mut faults = Vec::new();
    for page in &read {
        if !pages.contains(&page.as_str()) {
            faults.push(format!(
                "{page} is read as a guide by the script but is not in PAGES: its size is not held"
            ));
        }
    }
    for page in pages.iter().filter(|p| **p != ARCHITECTURE) {
        if !read.iter().any(|r| r == page) {
            faults.push(format!(
                "{page} is in PAGES but the script does not read it: the files and items it names are not held"
            ));
        }
    }
    faults
}

#[test]
fn the_pages_are_the_scripts_1330() {
    let script = read(".github/scripts/guides_check.py");
    assert_eq!(page_faults(&script, &PAGES), Vec::<String>::new());
    assert!(
        script_pages(&script)
            .expect("the script's pages")
            .contains(&"docs/GLOSSARY.md".to_string()),
        "the glossary is among the pages the script reads"
    );
    let dropped = script.replacen(", GLOSSARY)", ")", 1);
    assert_eq!(
        page_faults(&dropped, &PAGES),
        vec![
            "docs/GLOSSARY.md is in PAGES but the script does not read it: the files and items \
             it names are not held"
                .to_string()
        ]
    );
    let fewer: Vec<&str> = PAGES
        .into_iter()
        .filter(|p| *p != "docs/GLOSSARY.md")
        .collect();
    assert_eq!(
        page_faults(&script, &fewer),
        vec![
            "docs/GLOSSARY.md is read as a guide by the script but is not in PAGES: its size is \
             not held"
                .to_string()
        ]
    );
    let unset = script.replacen("GLOSSARY = \"docs/GLOSSARY.md\"", "", 1);
    assert_eq!(
        page_faults(&unset, &PAGES),
        vec!["the script's `PAGES` names `GLOSSARY`, which no line sets".to_string()]
    );
}

#[test]
fn the_skipped_folders_are_the_scripts_1331() {
    let script = read(".github/scripts/guides_check.py");
    let line = script
        .lines()
        .find(|l| l.starts_with("SKIP_DIRS = "))
        .expect("the script's SKIP_DIRS");
    for dir in SKIP_DIRS {
        assert!(
            line.contains(&format!("\"{dir}\"")),
            "{dir} is not in the script's SKIP_DIRS"
        );
    }
    assert_eq!(line.matches('"').count(), 2 * SKIP_DIRS.len(), "{line}");
}

/// The first row where section 15 of `docs/ARCH-RULES.md` differs from `LARGER` (the paths it
/// lists) or `NO_GUIDE` (the modules it lists), each in order, or `None`.
fn first_differing_rules_guide(rules: &str) -> Option<String> {
    let section = rules::flatten(rules::section(rules, "15."));
    let larger = rules::spans(rules::between(
        &section,
        "`LARGER`, each `(path, ceiling, reason)`:",
        ";",
    ));
    let no_guide = rules::spans(rules::between(
        &section,
        "`NO_GUIDE`, each `(module, reason)`:",
        ", each described",
    ));
    let held_larger: Vec<String> = LARGER
        .iter()
        .map(|(path, _, _)| (*path).to_owned())
        .collect();
    let held_no_guide: Vec<String> = NO_GUIDE
        .iter()
        .map(|(module, _)| (*module).to_owned())
        .collect();
    rules::first_differing_row("15.", &larger, &held_larger)
        .or_else(|| rules::first_differing_row("15.", &no_guide, &held_no_guide))
}

#[test]
fn the_rules_lists_of_guides_equal_the_tests() {
    assert_eq!(first_differing_rules_guide(&rules::document()), None);
}

#[test]
fn a_rules_guide_row_that_differs_is_named() {
    let rules = rules::document();
    let module = "`send_rule`, `outward_client`";
    assert!(rules.contains(module), "the plant found no helper modules");
    let changed = rules.replacen(module, "`outward_client`", 1);
    assert_eq!(
        first_differing_rules_guide(&changed).as_deref(),
        Some("docs/ARCH-RULES.md section 15, row 3: the document reads outward_client, the test holds send_rule")
    );
}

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
//!   guide, `RULES_CEILING` for a guide below the root in the rules form (its first line
//!   `# Rules`, #1330; the script's ceiling of that form, held equal), `GUIDE_CEILING` for each
//!   other, or the ceiling of its row in `LARGER` with the reason it is larger. A row's ceiling
//!   stands at most `SLACK` above its file, and a row whose file is within `GUIDE_CEILING`
//!   fails, so a row falls with its file; a row naming a guide in the rules form is not read;
//! - the pages `.github/scripts/guides_check.py` reads as guides (its `PAGES`) are this test's
//!   `PAGES` less `docs/ARCHITECTURE.md`, so a page added to or dropped from one list and not
//!   the other fails, naming it (#1330);
//! - the root guide opens with `## Reading order`, a list numbered from 1 with no gap whose
//!   every item opens with a code span naming a file of the tree;
//! - every top-level module of `src/lib.rs` has a guide at `src/<module>/CLAUDE.md` or is a
//!   row of `NO_GUIDE` with its reason (a row for a module that has a guide, or that
//!   `src/lib.rs` does not declare, fails);
//! - every module guide stands in the reading order, after the guides of the modules it may
//!   use, as `ORDER` in `tests/arch_module_graph_1331.rs` gives them;
//! - every guide whose nearest guide above it is the root's stands in the reading order; a
//!   deeper guide is found by its folder (#1330), so deleting one asks no edit of another.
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

/// The ceiling of every guide and of each document of `PAGES`, in bytes, but a row of
/// `LARGER`.
const GUIDE_CEILING: usize = 80 * 1024;

/// The ceiling of the root guide, in bytes: what every task needs (#1330).
const ROOT_CEILING: usize = 16 * 1024;

/// The first line of a guide below the root in the rules form (#1330).
const RULES_HEADING: &str = "# Rules";

/// The ceiling of a guide in the rules form, in bytes: the script's `RULES_CEILING`, held
/// equal by `the_rules_forms_ceiling_is_the_scripts_1330`.
const RULES_CEILING: usize = 6 * 1024;

/// How far a row's ceiling may stand above its file, in bytes: a file that shrinks lowers
/// its row.
const SLACK: usize = 32 * 1024;

/// The documents larger than `GUIDE_CEILING`, each `(path, ceiling in bytes, reason)`. A
/// commit that takes one past its ceiling raises the ceiling beside the text it adds.
const LARGER: &[(&str, usize, &str)] = &[
    (
        DIVERGENCES,
        412_099 + 8_192,
        "the list of every stated cross-SDK divergence, one row a matter",
    ),
    (
        "src/transaction/CLAUDE.md",
        176 * 1024,
        "the transaction module's guide covers the transaction, BEEF, the merkle path and \
         their readers and writers, the largest module of the crate",
    ),
    (
        "tests/CLAUDE.md",
        104_646 + 4_096,
        "the integration tests' guide carries the vector tables and the notes a binary's row \
         does not hold, beside the rows of `tests/rows/` and `tests/script_rows/`",
    ),
];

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

/// Whether `text`, the text of the guide at `path`, is in the rules form: a guide below the
/// root whose first line is `# Rules` (#1330), the script's `is_rules_form`.
fn is_rules_form(path: &str, text: &str) -> bool {
    path != ROOT_GUIDE
        && path.rsplit('/').next() == Some(GUIDE)
        && text.split('\n').next().map(str::trim_end) == Some(RULES_HEADING)
}

/// The faults of the documents' sizes: `sizes` each `(path, bytes)`, `rules_form` the guides
/// in the rules form (held to `RULES_CEILING`, their rows of `larger` not read).
fn ceiling_faults(
    sizes: &[(String, usize)],
    rules_form: &BTreeSet<String>,
    larger: &[(&str, usize, &str)],
) -> Vec<String> {
    let mut faults = Vec::new();
    let held: BTreeMap<&str, usize> = sizes.iter().map(|(p, n)| (p.as_str(), *n)).collect();
    for (path, size) in sizes {
        let row = larger.iter().find(|(p, _, _)| p == path);
        let (ceiling, remedy) = if path == ROOT_GUIDE {
            (
                ROOT_CEILING,
                "the root guide holds what every task needs; the rest goes to its page",
            )
        } else if rules_form.contains(path) {
            (RULES_CEILING, "a rule a test can hold is that test")
        } else {
            (
                row.map_or(GUIDE_CEILING, |(_, c, _)| *c),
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
        if rules_form.contains(*path) {
            continue;
        }
        match held.get(path) {
            None => faults.push(format!(
                "LARGER's row for {path} names no guide and no document of PAGES: remove it"
            )),
            Some(size) if *size <= GUIDE_CEILING => faults.push(format!(
                "LARGER's row for {path}: {size} bytes, within the ceiling of every guide \
                 ({GUIDE_CEILING}): remove the row"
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

/// The reading order of the root guide, as the file each item names, or the faults found.
fn reading_order(text: &str, exists: &dyn Fn(&str) -> bool) -> Result<Vec<String>, Vec<String>> {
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
    let mut files = Vec::new();
    for (number, line) in lines {
        if line.starts_with("## ") {
            break;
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
        let named = rest
            .strip_prefix('`')
            .and_then(|tail| tail.split_once('`'))
            .map(|(span, _)| span.to_string());
        match named {
            Some(file) if exists(&file) => files.push(file),
            Some(file) => {
                faults.push(format!(
                    "{ROOT_GUIDE}:{at}: `{file}` is no file of the tree"
                ));
                files.push(file);
            }
            None => {
                faults.push(format!(
                    "{ROOT_GUIDE}:{at}: the item opens with no code span naming its file"
                ));
                files.push(String::new());
            }
        }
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

/// The faults of guides the reading order leaves out: each guide whose nearest guide in a
/// folder above it is the root's stands in the reading order. A deeper guide is found by its
/// folder and named by no other (#1330): a guide in the rules form holds no line to name it in,
/// and a guide deleted asks no edit of the guide above it.
fn naming_faults(guides: &[String], reading: &[String]) -> Vec<String> {
    let held: BTreeSet<&str> = guides.iter().map(String::as_str).collect();
    let mut faults = Vec::new();
    for guide in guides {
        if guide == ROOT_GUIDE {
            continue;
        }
        let mut dir = folder(folder(guide));
        let parent = loop {
            let candidate = if dir.is_empty() {
                ROOT_GUIDE.to_string()
            } else {
                format!("{dir}/{GUIDE}")
            };
            if held.contains(candidate.as_str()) || dir.is_empty() {
                break candidate;
            }
            dir = folder(dir);
        };
        if parent != ROOT_GUIDE {
            continue;
        }
        if !reading.iter().any(|f| f == guide) {
            faults.push(format!(
                "{guide} is named by no guide: name it in the reading order of {ROOT_GUIDE}"
            ));
        }
    }
    faults
}

fn tree_reading_order() -> Vec<String> {
    let exists = |path: &str| !path.is_empty() && root().join(path).is_file();
    reading_order(&read(ROOT_GUIDE), &exists)
        .unwrap_or_else(|faults| panic!("the reading order:\n{}", faults.join("\n")))
}

fn report(faults: Vec<String>) {
    assert!(faults.is_empty(), "\n{}", faults.join("\n"));
}

#[test]
fn every_guide_is_within_its_ceiling_1331() {
    let mut documents = guides();
    documents.extend(PAGES.map(str::to_string));
    let mut rules_form = BTreeSet::new();
    let sizes: Vec<(String, usize)> = documents
        .into_iter()
        .map(|path| {
            let text = read(&path);
            if is_rules_form(&path, &text) {
                rules_form.insert(path.clone());
            }
            (path, text.len())
        })
        .collect();
    report(ceiling_faults(&sizes, &rules_form, LARGER));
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
    let order = tree_reading_order();
    assert!(order.contains(&ROOT_GUIDE.to_string()));
}

#[test]
fn every_module_has_a_guide_in_the_reading_order_or_a_row_1331() {
    let modules = lib_modules(&read(LIB));
    assert!(modules.contains("primitives") && modules.contains("identity"));
    let has_guide = |module: &str| root().join(format!("src/{module}/{GUIDE}")).is_file();
    let order = module_order(&read(MODULE_GRAPH));
    report(module_faults(
        &modules,
        &has_guide,
        &order,
        &tree_reading_order(),
        NO_GUIDE,
    ));
}

#[test]
fn every_guide_under_the_root_alone_is_in_the_reading_order_1331() {
    let guides = guides();
    assert!(guides.len() > 20, "the walk found {} guides", guides.len());
    report(naming_faults(&guides, &tree_reading_order()));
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

fn none() -> BTreeSet<String> {
    BTreeSet::new()
}

#[test]
fn a_guide_in_the_rules_form_past_its_ceiling_fails_and_its_row_is_not_read_1330() {
    let cut = names(&["src/a/CLAUDE.md"]);
    assert_eq!(
        ceiling_faults(&sizes(&[("src/a/CLAUDE.md", RULES_CEILING)]), &cut, &[]),
        [] as [std::string::String; 0]
    );
    let over = ceiling_faults(&sizes(&[("src/a/CLAUDE.md", RULES_CEILING + 1)]), &cut, &[]);
    assert_eq!(over.len(), 1, "{over:?}");
    assert!(
        over[0].contains("over its ceiling of 6144: a rule a test can hold is that test"),
        "{over:?}"
    );
    // a row of LARGER does not lift a guide in the rules form, and is not refused for its size
    let row = [("src/a/CLAUDE.md", 200_000, "a reason")];
    let lifted = ceiling_faults(&sizes(&[("src/a/CLAUDE.md", 7_000)]), &cut, &row);
    assert_eq!(lifted.len(), 1, "{lifted:?}");
    assert!(lifted[0].contains("over its ceiling of 6144"), "{lifted:?}");
    assert_eq!(
        ceiling_faults(&sizes(&[("src/a/CLAUDE.md", 3_000)]), &cut, &row),
        [] as [std::string::String; 0]
    );
    // the same row of a guide in the older form is still read
    let older = ceiling_faults(&sizes(&[("src/a/CLAUDE.md", 3_000)]), &none(), &row);
    assert!(older[0].contains("remove the row"), "{older:?}");
}

#[test]
fn the_root_guide_past_its_ceiling_fails_1330() {
    let root = |n| sizes(&[(ROOT_GUIDE, n)]);
    assert_eq!(
        ceiling_faults(&root(ROOT_CEILING), &none(), &[]),
        [] as [std::string::String; 0]
    );
    let over = ceiling_faults(&root(ROOT_CEILING + 1), &none(), &[]);
    assert_eq!(over.len(), 1, "{over:?}");
    assert!(
        over[0].starts_with("CLAUDE.md: 16385 bytes, over its ceiling of 16384"),
        "{over:?}"
    );
    // the root guide is never in the rules form, nor lifted by a row
    let row = [(ROOT_GUIDE, 100_000, "a reason")];
    let lifted = ceiling_faults(&root(ROOT_CEILING + 1), &none(), &row);
    assert!(
        lifted[0].contains("over its ceiling of 16384"),
        "{lifted:?}"
    );
}

#[test]
fn the_rules_form_is_read_from_a_guides_first_line_1330() {
    assert!(is_rules_form("src/a/CLAUDE.md", "# Rules\n\n1. A rule.\n"));
    assert!(is_rules_form("src/a/CLAUDE.md", "# Rules  \n"));
    assert!(!is_rules_form(ROOT_GUIDE, "# Rules\n"));
    assert!(!is_rules_form("docs/RULES.md", "# Rules\n"));
    assert!(!is_rules_form("src/a/CLAUDE.md", "# A guide\n\n# Rules\n"));
    assert!(!is_rules_form("src/a/CLAUDE.md", " # Rules\n"));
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
fn a_guide_past_its_ceiling_fails_naming_it_1331() {
    let faults = ceiling_faults(
        &sizes(&[("src/a/CLAUDE.md", GUIDE_CEILING + 1)]),
        &none(),
        &[],
    );
    assert_eq!(faults.len(), 1, "{faults:?}");
    assert!(faults[0].starts_with("src/a/CLAUDE.md: "), "{faults:?}");
    assert_eq!(
        ceiling_faults(&sizes(&[("src/a/CLAUDE.md", GUIDE_CEILING)]), &none(), &[]),
        [] as [std::string::String; 0]
    );
    let row = [("big/CLAUDE.md", 100_000, "a reason")];
    assert_eq!(
        ceiling_faults(&sizes(&[("big/CLAUDE.md", 100_000)]), &none(), &row),
        [] as [std::string::String; 0]
    );
    let over = ceiling_faults(&sizes(&[("big/CLAUDE.md", 100_001)]), &none(), &row);
    assert!(over[0].contains("over its ceiling of 100000"), "{over:?}");
}

#[test]
fn a_stale_or_loose_row_of_larger_fails_1331() {
    let gone = ceiling_faults(&[], &none(), &[("gone/CLAUDE.md", 100_000, "a reason")]);
    assert!(gone[0].contains("names no guide"), "{gone:?}");
    let small = ceiling_faults(
        &sizes(&[("s/CLAUDE.md", 1_000)]),
        &none(),
        &[("s/CLAUDE.md", 100_000, "a reason")],
    );
    assert!(small[0].contains("remove the row"), "{small:?}");
    let loose = ceiling_faults(
        &sizes(&[("l/CLAUDE.md", 90_000)]),
        &none(),
        &[("l/CLAUDE.md", 90_000 + SLACK + 1, "a reason")],
    );
    assert!(loose[0].contains("lower it"), "{loose:?}");
    let bare = ceiling_faults(
        &sizes(&[("b/CLAUDE.md", 90_000)]),
        &none(),
        &[("b/CLAUDE.md", 90_000, " ")],
    );
    assert!(bare[0].contains("no reason"), "{bare:?}");
}

const ORDERED: &str = "# T\n\nintro\n\n## Reading order\n\nprose\n\n1. `a.md`: one.\n2. `CLAUDE.md`: two.\n\n## Next\n\n3. `x.md`\n";

fn every_file(path: &str) -> bool {
    !path.is_empty()
}

#[test]
fn a_reading_order_is_read_to_its_section_end_1331() {
    assert_eq!(
        reading_order(ORDERED, &every_file),
        Ok(vec!["a.md".to_string(), "CLAUDE.md".to_string()])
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

#[test]
fn a_guide_under_the_root_alone_out_of_the_reading_order_fails_1331() {
    let guides = files(&[
        "CLAUDE.md",
        "src/CLAUDE.md",
        "src/a/CLAUDE.md",
        "src/a/deep/inner/CLAUDE.md",
        "tests/CLAUDE.md",
        "fuzz/fuzz_targets/CLAUDE.md",
    ]);
    let reading = files(&[
        "CLAUDE.md",
        "src/CLAUDE.md",
        "tests/CLAUDE.md",
        "fuzz/fuzz_targets/CLAUDE.md",
    ]);
    // a deeper guide is named by no other and is no fault
    assert_eq!(
        naming_faults(&guides, &reading),
        [] as [std::string::String; 0]
    );
    let short = files(&["CLAUDE.md", "src/CLAUDE.md"]);
    assert_eq!(
        naming_faults(&guides, &short),
        vec![
            "tests/CLAUDE.md is named by no guide: name it in the reading order of CLAUDE.md"
                .to_string(),
            "fuzz/fuzz_targets/CLAUDE.md is named by no guide: name it in the reading order of \
             CLAUDE.md"
                .to_string(),
        ]
    );
}

/// A scratch tree under the system's temporary folder, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("bsv-rs-guides-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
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
        let _ = fs::remove_dir_all(&self.0);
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

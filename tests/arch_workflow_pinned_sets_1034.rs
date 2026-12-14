//! What every workflow says for each key by which it can reach the daily alarm or the tag's
//! gate from outside their two pinned blocks is written down once, here, as a set (#1034's
//! fifth and sixth folds).
//!
//! `advisories.yml` is pinned from its `on:` line to its end and `release.yml`'s `advisories`
//! job byte for byte (`arch_advisories_1034.rs`). Another file reaches them through the platform
//! alone, and the platform's documents name how (read on 2026-11-17; the table, with the page
//! and the sentence of each row, is `docs/lanes/fix-1034-deny-shape.md`, "The keys that reach
//! the alarm from another file"):
//!
//! - a concurrency group, at a workflow's top level or a job's, is the repository's, and its
//!   name is case insensitive: a run of another workflow in the group `Advisories` cancels the
//!   daily run's pending one, or its running one under `cancel-in-progress: true`;
//! - a job that calls a reusable workflow (`jobs.<id>.uses`, of this repository or another)
//!   runs that file's jobs, with what it passes (`secrets:`);
//! - a trigger by which one workflow reacts to or is started by another (`workflow_run`,
//!   `workflow_call`, `workflow_dispatch`, `repository_dispatch`);
//! - a token's grant: `actions: write` cancels, re-runs or disables another workflow's run,
//!   `issues: write` closes or rewrites the alarm's issue; a job that states no permissions in a
//!   workflow that states none takes the repository's default, which no file shows;
//! - an expression, the one place a secret or the job's token is named (a token's power is not
//!   in the file): since the sixth fold every expression of every workflow is one set,
//!   `EXPRESSIONS`, and nothing about what an expression names is read from its spelling (the
//!   fifth fold's `TOKENS` matched three spellings, and `${{ toJSON(secrets) }}` and
//!   `${{ github['token'] }}` in a new job passed it). The jobs handed a secret are chosen by
//!   hand from that set (`SECRETS`), never by a matcher.
//!
//! These are not compared with a list of bad values (four folds each closed the comparisons the
//! read before had broken). The complete set of (file, path, value) for each key in the
//! repository today is pinned, one file a workflow: `tests/workflow_pins/<stem>.pins` holds the
//! rows of `.github/workflows/<stem>.yml`, one row a line (its set, the key's path and its value,
//! the two texts JSON strings), and no count of rows is written anywhere. A value added, removed
//! or changed anywhere fails by the set's name, and a deliberate change edits the workflow's pin
//! file in the same commit, where a reviewer reads it; two changes of two workflows edit two pin
//! files. The pin files and the workflows are one to one: a workflow with no pin file, and a pin
//! file with no workflow, fail by name. The node oracle's judge's two workflows have no pin file
//! ([`JUDGE_WORKFLOWS`]): the judge's own test pins each whole. The paths are read by `support/workflow_style.rs`'s `key_paths`, sound on the plain style
//! (`arch_workflow_plain_style_1034.rs`), whose pairs equal a real parser's on every workflow
//! and on every respelled copy the style lets through (the lane record's differential).
//!
//! A concurrency group's name is compared as the platform compares it: its text outside
//! `${{ ... }}` folded for case, an expression kept as its text. Read at the string level; no
//! network, no environment.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/action_pins.rs"]
mod action_pins;
#[path = "support/workflow_style.rs"]
mod workflow_style;

use workflow_style::*;

/// One pinned row: the file, the key's path, its value.
type Row = (String, String, String);

/// A name folded as the platform folds a concurrency group's: lower case outside `${{ ... }}`,
/// each expression kept as written.
fn fold_group(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some(open) = rest.find("${{") {
        out.push_str(&rest[..open].to_lowercase());
        let close = rest[open..].find("}}").map_or(rest.len(), |c| open + c + 2);
        out.push_str(&rest[open..close]);
        rest = &rest[close..];
    }
    out.push_str(&rest.to_lowercase());
    out
}

fn steps(path: &str) -> Vec<&str> {
    path.split('/').collect()
}

/// The pairs under any `concurrency` key, a group's name folded.
fn groups(file: &str, pairs: &[Pair]) -> Vec<Row> {
    pairs
        .iter()
        .filter(|(p, _)| steps(p).contains(&"concurrency"))
        .map(|(p, v)| {
            let group = p.ends_with("concurrency") || p.ends_with("concurrency/group");
            let value = if group { fold_group(v) } else { v.clone() };
            (file.to_owned(), p.clone(), value)
        })
        .collect()
}

/// A job's call of a reusable workflow and what it passes: `jobs/<id>/uses`,
/// `jobs/<id>/secrets...`, `jobs/<id>/cache-mode` and any `cache-mode` (the cache the called
/// workflow may ask).
fn calls(file: &str, pairs: &[Pair]) -> Vec<Row> {
    pairs
        .iter()
        .filter(|(p, _)| {
            let s = steps(p);
            (s.len() >= 3 && s[0] == "jobs" && matches!(s[2], "uses" | "secrets"))
                || s.contains(&"cache-mode")
        })
        .map(|(p, v)| (file.to_owned(), p.clone(), v.clone()))
        .collect()
}

/// The events of a file (`on/<event>`, `on/[i]` or `on` itself, as `(file, "on", event)`), and
/// every pair but a `description` under the four by which a workflow reacts to or is started by another.
fn triggers(file: &str, pairs: &[Pair]) -> Vec<Row> {
    let mut rows = Vec::new();
    for (p, v) in pairs {
        let s = steps(p);
        if s[0] != "on" {
            continue;
        }
        let event = match s.get(1) {
            None => v.as_str(),
            Some(step) if step.starts_with('[') => v.as_str(),
            Some(step) => step,
        };
        rows.push((file.to_owned(), "on".to_owned(), event.to_owned()));
        if s.len() > 2
            && s.last() != Some(&"description")
            && matches!(
                s[1],
                "workflow_run" | "workflow_call" | "workflow_dispatch" | "repository_dispatch"
            )
        {
            rows.push((file.to_owned(), p.clone(), v.clone()));
        }
    }
    rows.sort();
    rows.dedup();
    rows
}

/// Every permission a workflow states, at its top level or a job's; and each job that states
/// none in a workflow that states none, as `(file, jobs/<id>, "the repository's default")`.
fn permissions(file: &str, pairs: &[Pair]) -> Vec<Row> {
    let mut rows: Vec<Row> = pairs
        .iter()
        .filter(|(p, _)| {
            let s = steps(p);
            s[0] == "permissions" || (s.len() >= 3 && s[0] == "jobs" && s[2] == "permissions")
        })
        .map(|(p, v)| (file.to_owned(), p.clone(), v.clone()))
        .collect();
    let top = pairs.iter().any(|(p, _)| steps(p)[0] == "permissions");
    if !top {
        let mut jobs: Vec<&str> = pairs
            .iter()
            .filter_map(|(p, _)| {
                let s = steps(p);
                (s[0] == "jobs" && s.len() >= 2).then(|| s[1])
            })
            .collect();
        jobs.dedup();
        for job in jobs {
            let stated = pairs.iter().any(|(p, _)| {
                let s = steps(p);
                s.len() >= 3 && s[0] == "jobs" && s[1] == job && s[2] == "permissions"
            });
            if !stated {
                rows.push((
                    file.to_owned(),
                    format!("jobs/{job}"),
                    "the repository's default".to_owned(),
                ));
            }
        }
    }
    rows
}

/// The end of the expression opening at `open` (`${{`) in `value`: just past the earliest `}}`
/// outside a single-quoted string (the expression language's one string form, `''` inside it a
/// quote, which toggling on each `'` reads), or the value's end when none closes it.
fn expression_end(value: &str, open: usize) -> usize {
    let bytes = value.as_bytes();
    let mut in_string = false;
    let mut j = open + 3;
    while j < bytes.len() {
        if bytes[j] == b'\'' {
            in_string = !in_string;
        } else if !in_string && bytes[j] == b'}' && bytes.get(j + 1) == Some(&b'}') {
            return j + 2;
        }
        j += 1;
    }
    bytes.len()
}

/// Every expression of a workflow, as `(file, path, text as written)`: the whole value of every
/// key named `if` (the conditional keys, `jobs/<id>/if` and `jobs/<id>/steps/[i]/if`, take an
/// expression with or without `${{ }}`; a key of that name elsewhere is pinned whole too), and
/// every `${{ ... }}` of every other value, a block scalar's body read as the parser reads it
/// (folded lines joined). Nothing about what an expression names is read: the set is compared
/// whole with the pinned `EXPRESSIONS` (#1034's sixth fold).
fn expressions(file: &str, pairs: &[Pair]) -> Vec<Row> {
    let mut rows = Vec::new();
    for (p, v) in pairs {
        if p == "if" || p.ends_with("/if") {
            rows.push((file.to_owned(), p.clone(), v.clone()));
            continue;
        }
        let mut at = 0;
        while let Some(found) = v[at..].find("${{") {
            let open = at + found;
            let close = expression_end(v, open);
            rows.push((file.to_owned(), p.clone(), v[open..close].to_owned()));
            at = close;
        }
    }
    rows
}

/// FNV-1a over a job's pairs, each path and value followed by a zero byte.
fn digest(pairs: &[&Pair]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for (p, v) in pairs {
        for byte in p.bytes().chain([0]).chain(v.bytes()).chain([0]) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("{hash:016x}")
}

/// Each job that holds a power the file does not bound (a grant of `actions: write`,
/// `issues: write` or `write-all`, its own or its workflow's when it states none; or a row of
/// `SECRETS`, the hand-chosen expressions that hand it a secret, whose scope no file shows,
/// given as `secrets`), pinned whole by a digest of its pairs:
/// `(file, jobs/<id>, digest)`. Any line of such a job changed (a step that runs
/// `gh run cancel` or closes an issue, where the grant already stands) moves its digest.
fn holders(file: &str, pairs: &[Pair], secrets: &[Row]) -> Vec<Row> {
    let grants = |prefix: &str| {
        pairs.iter().any(|(p, v)| {
            p.strip_prefix(prefix).is_some_and(|rest| {
                (rest.is_empty() && v == "write-all")
                    || (matches!(rest, "/actions" | "/issues") && v == "write")
            })
        })
    };
    let top = grants("permissions");
    let mut jobs: Vec<&str> = pairs
        .iter()
        .filter_map(|(p, _)| {
            let s = steps(p);
            (s[0] == "jobs" && s.len() >= 2).then(|| s[1])
        })
        .collect();
    jobs.dedup();
    let mut rows = Vec::new();
    for job in jobs {
        let prefix = format!("jobs/{job}/");
        let own: Vec<&Pair> = pairs
            .iter()
            .filter(|(p, _)| p.starts_with(&prefix))
            .collect();
        let states = own
            .iter()
            .any(|(p, _)| p.starts_with(&format!("{prefix}permissions")));
        let granted = grants(&format!("{prefix}permissions")) || (top && !states);
        let secret = secrets
            .iter()
            .any(|(f, p, _)| f == file && p.starts_with(&prefix));
        if granted || secret {
            rows.push((file.to_owned(), format!("jobs/{job}"), digest(&own)));
        }
    }
    rows
}

/// The six pinned sets, by name, each its reader (a workflow's name, its pairs and the pinned
/// `SECRETS` rows).
type Reader = fn(&str, &[Pair], &[Row]) -> Vec<Row>;
const SETS: [(&str, Reader); 6] = [
    ("GROUPS", |f, p, _| groups(f, p)),
    ("CALLS", |f, p, _| calls(f, p)),
    ("TRIGGERS", |f, p, _| triggers(f, p)),
    ("PERMISSIONS", |f, p, _| permissions(f, p)),
    ("EXPRESSIONS", |f, p, _| expressions(f, p)),
    ("HOLDERS", holders),
];

/// The names a row of a pin file may open with: the six sets and the hand-chosen `SECRETS`.
const PIN_NAMES: [&str; 7] = [
    "GROUPS",
    "CALLS",
    "TRIGGERS",
    "PERMISSIONS",
    "EXPRESSIONS",
    "SECRETS",
    "HOLDERS",
];

/// The folder of the pins, one file a workflow: `<stem>.pins` for `.github/workflows/<stem>.yml`.
const PIN_FOLDER: &str = "tests/workflow_pins";

/// One pin file as read: the workflow it pins (by the file's name) and its rows, each the name
/// of its set and the row `(workflow, path, value)`.
type PinFile = (String, Vec<(String, Row)>);

/// The workflow a pin file's name pins, `<stem>.pins` for `<stem>.yml`.
fn workflow_stem(workflow: &str) -> &str {
    workflow
        .strip_suffix(".yml")
        .or_else(|| workflow.strip_suffix(".yaml"))
        .unwrap_or(workflow)
}

/// The rows of one pin file's text: a line that is empty or opens with `#` is none; every other
/// line is `<SET> "<path>" "<value>"`, the two texts JSON strings. A line in no such form, or a
/// set that is not one of [`PIN_NAMES`], is an error naming the file and the line.
fn pin_rows(name: &str, workflow: &str, text: &str) -> (Vec<(String, Row)>, Vec<String>) {
    let mut rows = Vec::new();
    let mut errors = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = format!("{PIN_FOLDER}/{name}:{}", n + 1);
        let Some((set, rest)) = line.split_once(' ') else {
            errors.push(format!("{at}: no set, path and value: {line:?}"));
            continue;
        };
        if !PIN_NAMES.contains(&set) {
            errors.push(format!("{at}: {set:?} is no pinned set"));
            continue;
        }
        let texts: Result<Vec<String>, _> = serde_json::Deserializer::from_str(rest)
            .into_iter::<String>()
            .collect();
        match texts.as_deref() {
            Ok([path, value]) => rows.push((
                set.to_owned(),
                (workflow.to_owned(), path.clone(), value.clone()),
            )),
            _ => errors.push(format!(
                "{at}: not a path and a value, each a JSON string: {line:?}"
            )),
        }
    }
    (rows, errors)
}

/// The stem of a pin file's name, `<stem>.pins`; `None` for any other entry of the folder.
fn pin_stem(name: &str, is_file: bool) -> Option<&str> {
    name.strip_suffix(".pins")
        .filter(|s| is_file && !s.is_empty())
}

/// Every pin file of [`PIN_FOLDER`], by the workflow it pins; an entry that is not a
/// `<stem>.pins` file, or is not UTF-8, is refused by name, and so is a line of one that is no row.
fn pin_folder(workflows: &[(String, String)]) -> (Vec<PinFile>, Vec<String>) {
    let dir = format!("{}/{PIN_FOLDER}", env!("CARGO_MANIFEST_DIR"));
    let mut pins = Vec::new();
    let mut errors = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{dir}: {e}"))
        .map(|entry| entry.expect("an entry"))
        .collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_file = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
        let Some(stem) = pin_stem(&name, is_file) else {
            errors.push(format!("{PIN_FOLDER}/{name}: not a `<stem>.pins` file"));
            continue;
        };
        let Ok(text) = String::from_utf8(std::fs::read(entry.path()).expect("a pin file")) else {
            errors.push(format!("{PIN_FOLDER}/{name}: not UTF-8"));
            continue;
        };
        // the workflow it pins, by its own name where one is there, else `<stem>.yml`
        let workflow = workflows
            .iter()
            .map(|(w, _)| w.as_str())
            .find(|w| workflow_stem(w) == stem)
            .map_or_else(|| format!("{stem}.yml"), str::to_owned);
        let (rows, mut bad) = pin_rows(&name, &workflow, &text);
        errors.append(&mut bad);
        pins.push((workflow, rows));
    }
    (pins, errors)
}

/// Where the pin files and the workflows are not one to one: a workflow with no pin file, a pin
/// file with no workflow, two workflows of one stem.
fn pin_file_errors(pins: &[PinFile], workflows: &[String]) -> Vec<String> {
    let mut errors = Vec::new();
    for workflow in workflows {
        let stem = workflow_stem(workflow);
        if workflows
            .iter()
            .filter(|w| workflow_stem(w) == stem)
            .count()
            > 1
        {
            errors.push(format!(
                "PIN FILES: two workflows of the stem {stem:?}, which one pin file `{PIN_FOLDER}/{stem}.pins` cannot tell apart (#1034)"
            ));
        }
        if !pins.iter().any(|(w, _)| w == workflow) {
            errors.push(format!(
                "PIN FILES: the workflow {workflow} has no pin file: `{PIN_FOLDER}/{stem}.pins` holds its rows, written in the commit that adds it (#1034)"
            ));
        }
    }
    for (workflow, _) in pins {
        if !workflows.contains(workflow) {
            errors.push(format!(
                "PIN FILES: the pin file `{PIN_FOLDER}/{}.pins` pins no workflow of `.github/workflows/`: a removed workflow takes its pin file with it (#1034)",
                workflow_stem(workflow)
            ));
        }
    }
    errors
}

/// The pinned rows of one set (`name`), every pin file's.
fn pinned(pins: &[PinFile], name: &str) -> Vec<Row> {
    pins.iter()
        .flat_map(|(_, rows)| rows.iter())
        .filter(|(set, _)| set == name)
        .map(|(_, row)| row.clone())
        .collect()
}

/// Where the workflows' rows of each set differ from their pin files: each row added or
/// removed, named by the set and the pin file; and where the pin files and the workflows are
/// not one to one.
fn set_errors(pins: &[PinFile], files: &[(String, String)]) -> Vec<String> {
    let read: Vec<(String, Vec<Pair>)> = files
        .iter()
        .map(|(file, text)| (file.clone(), key_paths(text)))
        .collect();
    set_errors_of(pins, &read)
}

/// [`set_errors`] on each file's pairs, however they were read (the differential hands it a
/// real parser's).
fn set_errors_of(pins: &[PinFile], files: &[(String, Vec<Pair>)]) -> Vec<String> {
    let names: Vec<String> = files.iter().map(|(file, _)| file.clone()).collect();
    let mut errors = pin_file_errors(pins, &names);
    let secrets = pinned(pins, "SECRETS");
    for (name, reader) in SETS {
        let mut found: Vec<Row> = files
            .iter()
            .flat_map(|(file, pairs)| reader(file, pairs, &secrets))
            .collect();
        found.sort();
        let mut expected = pinned(pins, name);
        expected.sort();
        let mut rest = expected.clone();
        for row in &found {
            if let Some(at) = rest.iter().position(|r| r == row) {
                rest.remove(at);
            } else {
                errors.push(format!(
                    "{name}: a row the workflows hold and the pin does not: {row:?} (a change of a key that can reach the alarm or the tag's gate; a deliberate one edits its row in `{PIN_FOLDER}/{}.pins` in the same commit, #1034)",
                    workflow_stem(&row.0)
                ));
            }
        }
        for row in rest {
            errors.push(format!(
                "{name}: a row the pin holds and the workflows do not: {row:?} (`{PIN_FOLDER}/{}.pins`, #1034)",
                workflow_stem(&row.0)
            ));
        }
    }
    errors
}

/// The pin files, every line a row (a line that is none fails here, by its file and line).
fn pins() -> Vec<PinFile> {
    let (files, errors) = workflow_folder();
    assert!(errors.is_empty(), "{errors:?}");
    let (pins, errors) = pin_folder(&files);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    pins
}

/// The node oracle's judge's two workflows, which no pin file of this test holds: the judge's
/// own test pins each whole, byte for byte (`arch_ci_sibling_judge_97.rs`,
/// `the_two_workflows_of_the_judge_are_pinned_whole_97`), and a pin file here is the crate's,
/// so a change of either workflow would need a pull request of each class.
const JUDGE_WORKFLOWS: [&str; 2] = ["sibling-judge.yml", "sibling-run.yml"];

/// Every workflow, each action's commit id and version masked.
fn every_workflow() -> Vec<(String, String)> {
    let (files, errors) = workflow_folder();
    assert!(errors.is_empty(), "{errors:?}");
    assert!(files.len() >= 15, "{} workflows", files.len());
    // An action's commit id and version are the workflow's alone (`support/action_pins.rs`).
    files
        .into_iter()
        .map(|(name, text)| (name, action_pins::masked(&text)))
        .collect()
}

/// The workflows the pin files hold: every one but [`JUDGE_WORKFLOWS`].
fn files() -> Vec<(String, String)> {
    every_workflow()
        .into_iter()
        .filter(|(name, _)| !JUDGE_WORKFLOWS.contains(&name.as_str()))
        .collect()
}

/// A copy of the workflows with `file`'s text replaced through `edit`.
fn planted(
    files: &[(String, String)],
    file: &str,
    edit: impl Fn(&str) -> String,
) -> Vec<(String, String)> {
    let mut copy = files.to_vec();
    let text = &mut copy.iter_mut().find(|(n, _)| n == file).expect(file).1;
    let changed = edit(text);
    assert_ne!(&changed, text, "{file}: the plant changed nothing");
    *text = changed;
    copy
}

fn refused_by(errors: &[String], pin: &str) {
    assert!(
        errors.iter().any(|e| e.starts_with(&format!("{pin}: "))),
        "not refused by {pin}: {errors:?}"
    );
}

#[test]
fn every_set_equals_its_pin_on_the_tree_1034() {
    let files = files();
    let pins = pins();
    for (name, text) in &files {
        assert_eq!(style_errors(name, text), Vec::<String>::new());
        assert!(
            !key_paths(text).iter().any(|(p, _)| p == "<unread>"),
            "{name}"
        );
    }
    let errors = set_errors(&pins, &files);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// The judge's two workflows are pinned by their own class alone: no pin file here holds a row
/// of either, a pin file written for one is refused as pinning no workflow of the sets, and the
/// judge's test pins both whole: the list its test asserts empty (`judge_pins`) holds a
/// byte-for-byte comparison of each, against a constant equal to the workflow's text.
#[test]
fn the_judges_two_workflows_are_pinned_by_their_own_test_alone_1034() {
    let every = every_workflow();
    let files = files();
    let pins = pins();
    for judge in JUDGE_WORKFLOWS {
        assert!(every.iter().any(|(n, _)| n == judge), "{judge}");
        assert!(!files.iter().any(|(n, _)| n == judge), "{judge}");
        assert!(!pins.iter().any(|(w, _)| w == judge), "{judge}");
        let mut planted = pins.clone();
        planted.push((judge.to_owned(), Vec::new()));
        refused_by(&set_errors(&planted, &files), "PIN FILES");
    }
    let root = env!("CARGO_MANIFEST_DIR");
    let judge_test = std::fs::read_to_string(format!("{root}/tests/arch_ci_sibling_judge_97.rs"))
        .expect("the judge's test");
    let workflow = |path: &str| {
        std::fs::read_to_string(format!("{root}/{path}"))
            .map(|t| t.replace("\r\n", "\n"))
            .ok()
    };
    // The pinned paths in the order of `JUDGE_WORKFLOWS`, so a member twice is no set's equal.
    let pinned = |text: &str| {
        judge_pins(text, &workflow).map(|mut paths| {
            paths.sort();
            paths
        })
    };
    let whole: Vec<String> = JUDGE_WORKFLOWS
        .iter()
        .map(|judge| format!(".github/workflows/{judge}"))
        .collect();
    assert_eq!(pinned(&judge_test), Ok(whole.clone()));
    // The pin weakened three ways, each refused: a member taken out of the list, a member's
    // comparison replaced by a mention of its name, and a member left only in a comment.
    let run =
        "        first_difference(\".github/workflows/sibling-run.yml\", SIBLING_RUN, &run),\n";
    let judge = "first_difference(\".github/workflows/sibling-judge.yml\", SIBLING_JUDGE, &judge)";
    for planted in [
        judge_test.replacen(run, "", 1),
        judge_test.replacen(
            judge,
            "judge.contains(\"sibling-judge\").then(String::new)",
            1,
        ),
        judge_test.replacen(run, &format!("        // {}", run.trim_start()), 1),
    ] {
        assert_ne!(planted, judge_test, "a plant that changes nothing");
        assert_ne!(pinned(&planted), Ok(whole.clone()));
    }
}

/// A token of Rust's text as `judge_pins` reads it: a comment is no token, so a name in one is
/// never read as code, and a string's value is one token, so a name in one is never a call.
#[derive(Debug, PartialEq)]
enum Token {
    Word(String),
    Text(String),
    Mark(char),
}

/// The tokens of `source`, comments dropped and each string literal (plain or raw) its value.
fn tokens(source: &str) -> Vec<Token> {
    let chars: Vec<char> = source.chars().collect();
    let at = |i: usize| chars.get(i).copied().unwrap_or('\0');
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = at(i);
        if c.is_whitespace() {
            i += 1;
        } else if c == '/' && at(i + 1) == '/' {
            while i < chars.len() && at(i) != '\n' {
                i += 1;
            }
        } else if c == '/' && at(i + 1) == '*' {
            let mut depth = 0;
            loop {
                if at(i) == '/' && at(i + 1) == '*' {
                    depth += 1;
                    i += 2;
                } else if at(i) == '*' && at(i + 1) == '/' {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else if i >= chars.len() {
                    break;
                } else {
                    i += 1;
                }
            }
        } else if c == 'r' && (at(i + 1) == '"' || (at(i + 1) == '#' && "#\"".contains(at(i + 2))))
        {
            let hashes = chars[i + 1..].iter().take_while(|&&h| h == '#').count();
            let close: String = std::iter::once('"')
                .chain("#".repeat(hashes).chars())
                .collect();
            let start = i + 2 + hashes;
            let rest: String = chars[start..].iter().collect();
            let end = rest.find(&close).unwrap_or(rest.len());
            out.push(Token::Text(rest[..end].to_owned()));
            i = start + rest[..end].chars().count() + close.chars().count();
        } else if c == '"' {
            let mut value = String::new();
            i += 1;
            while i < chars.len() && at(i) != '"' {
                if at(i) == '\\' {
                    value.push(match at(i + 1) {
                        'n' => '\n',
                        other => other,
                    });
                    i += 2;
                } else {
                    value.push(at(i));
                    i += 1;
                }
            }
            out.push(Token::Text(value));
            i += 1;
        } else if c == '\'' && (at(i + 1) == '\\' || at(i + 2) == '\'') {
            i += if at(i + 1) == '\\' { 3 } else { 2 };
            while i < chars.len() && at(i) != '\'' {
                i += 1;
            }
            out.push(Token::Mark('\''));
            i += 1;
        } else if c.is_alphanumeric() || c == '_' {
            let start = i;
            while at(i).is_alphanumeric() || at(i) == '_' {
                i += 1;
            }
            out.push(Token::Word(chars[start..i].iter().collect()));
        } else {
            out.push(Token::Mark(c));
            i += 1;
        }
    }
    out
}

/// The workflows the judge's test pins whole, read from its code: in its test
/// `the_two_workflows_of_the_judge_are_pinned_whole_97`, the list it asserts empty, `let errors:
/// Vec<String> = [..].into_iter().flatten().collect(); assert!(errors.is_empty()`, each of whose
/// members is `first_difference("<path>", <CONST>, &<var>)`, with `let <var> = read("<path>");`
/// before it in the test and a top-level `const <CONST>: &str = "..";` whose value is the file
/// at `<path>` as `workflow` reads it. Any other member, a list of any other shape or a pin that
/// is not the file's text is an `Err`; the members' paths are returned in their order. What
/// `first_difference` does with the two texts is held by the judge's test itself, which asserts
/// the difference it gives for a planted line.
fn judge_pins(
    source: &str,
    workflow: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<String>, String> {
    use Token::{Mark, Text, Word};
    let word = |w: &str| Word(w.to_owned());
    let marks = |s: &str| s.chars().map(Mark).collect::<Vec<_>>();
    let find =
        |hay: &[Token], needle: &[Token]| hay.windows(needle.len()).position(|w| w == needle);
    let all = tokens(source);
    let head: Vec<Token> = [
        marks("#["),
        vec![word("test")],
        marks("]"),
        vec![word("fn")],
    ]
    .into_iter()
    .flatten()
    .chain([word("the_two_workflows_of_the_judge_are_pinned_whole_97")])
    .chain(marks("(){"))
    .collect();
    let open = find(&all, &head)
        .ok_or("no test `the_two_workflows_of_the_judge_are_pinned_whole_97`")?
        + head.len();
    let mut depth = 1;
    let close = all[open..]
        .iter()
        .position(|t| {
            depth += match t {
                Mark('{') => 1,
                Mark('}') => -1,
                _ => 0,
            };
            depth == 0
        })
        .ok_or("the test has no end")?;
    let body = &all[open..open + close];
    let list_head: Vec<Token> = [
        word("let"),
        word("errors"),
        Mark(':'),
        word("Vec"),
        Mark('<'),
    ]
    .into_iter()
    .chain([word("String"), Mark('>'), Mark('='), Mark('[')])
    .collect();
    let start = find(body, &list_head).ok_or("no `let errors: Vec<String> = [` in the test")?
        + list_head.len();
    let end = start + find(&body[start..], &[Mark(']')]).ok_or("the list has no end")?;
    let tail: Vec<Token> = [
        marks("]."),
        vec![word("into_iter")],
        marks("()."),
        vec![word("flatten")],
    ]
    .into_iter()
    .flatten()
    .chain(marks("()."))
    .chain([word("collect")])
    .chain(marks("();"))
    .chain([
        word("assert"),
        Mark('!'),
        Mark('('),
        word("errors"),
        Mark('.'),
    ])
    .chain([word("is_empty"), Mark('('), Mark(')')])
    .collect();
    if body.get(end..end + tail.len()) != Some(&tail[..]) {
        return Err("the list is not collected and asserted empty".to_owned());
    }
    let mut paths = Vec::new();
    let mut level = 0;
    let members = body[start..end].split(|t| {
        level += match t {
            Mark('(') => 1,
            Mark(')') => -1,
            _ => 0,
        };
        level == 0 && *t == Mark(',')
    });
    for member in members.filter(|m| !m.is_empty()) {
        let [Word(call), Mark('('), Text(path), Mark(','), Word(pin), Mark(','), Mark('&'), Word(var), Mark(')')] =
            member
        else {
            return Err(format!(
                "a member of the list is no byte-for-byte pin: {member:?}"
            ));
        };
        if call != "first_difference" {
            return Err(format!("a member of the list calls `{call}`"));
        }
        let binding = [word("let"), word(var), Mark('='), word("read"), Mark('(')]
            .into_iter()
            .chain([Text(path.clone()), Mark(')'), Mark(';')])
            .collect::<Vec<_>>();
        if find(&body[..start], &binding).is_none() {
            return Err(format!("`{var}` is not `read(\"{path}\")` in the test"));
        }
        let constant = [
            word("const"),
            word(pin),
            Mark(':'),
            Mark('&'),
            word("str"),
            Mark('='),
        ];
        let value = find(&all, &constant)
            .and_then(|at| {
                match (
                    all.get(at + constant.len()),
                    all.get(at + constant.len() + 1),
                ) {
                    (Some(Text(value)), Some(Mark(';'))) => Some(value),
                    _ => None,
                }
            })
            .ok_or(format!("no `const {pin}: &str` in the judge's test"))?;
        if workflow(path).as_ref() != Some(value) {
            return Err(format!("`{pin}` is not the text of {path}"));
        }
        paths.push(path.clone());
    }
    Ok(paths)
}

#[test]
fn a_group_name_is_folded_for_case_and_an_expression_kept_1034() {
    assert_eq!(fold_group("Advisories"), "advisories");
    assert_eq!(
        fold_group("Release-${{ github.REF }}-X"),
        "release-${{ github.REF }}-x"
    );
    assert_eq!(fold_group("${{ 'Advisories' }}"), "${{ 'Advisories' }}");
}

#[test]
fn the_re_reads_two_plants_are_refused_by_their_pins_1034() {
    let files = files();
    let pins = pins();
    // a group in another case, in a job of msrv.yml and at its top level
    let job = planted(&files, "msrv.yml", |t| {
        t.replacen(
            "    runs-on: ubuntu-latest\n",
            "    runs-on: ubuntu-latest\n    concurrency: Advisories\n",
            1,
        )
    });
    refused_by(&set_errors(&pins, &job), "GROUPS");
    let top = planted(&files, "msrv.yml", |t| {
        t.replacen("  group: msrv-", "  group: Release-x-msrv-", 1)
    });
    refused_by(&set_errors(&pins, &top), "GROUPS");
    // another repository's reusable workflow at indentation 6, which the plain style before
    // the fifth fold let through
    let call = planted(&files, "docs.yml", |t| {
        format!("{t}  other:\n      uses: someone/else/.github/workflows/x.yml@0123456789012345678901234567890123456789\n")
    });
    refused_by(&set_errors(&pins, &call), "CALLS");
    assert!(style_errors(
        "docs.yml",
        &call.iter().find(|(n, _)| n == "docs.yml").expect("docs").1
    )
    .iter()
    .any(|e| e.contains("a block indented 4 spaces under its key")));
}

#[test]
fn each_kind_of_change_is_refused_by_its_pin_in_any_file_and_at_any_level_1034() {
    let files = files();
    let pins = pins();
    // a group written in another case, in every file, at the top level and in a job
    for (name, text) in &files {
        if text.contains("\nconcurrency:\n  group: ") {
            let copy = planted(&files, name, |t| {
                let at = t.find("\nconcurrency:\n  group: ").expect("group") + 23;
                let mut s = t.to_owned();
                let c = s[at..].chars().next().expect("a name");
                s.replace_range(at..at + c.len_utf8(), &c.to_uppercase().to_string());
                s
            });
            // an upper-cased leading letter is the same group to the platform: not a change
            assert!(
                set_errors(&pins, &copy).is_empty(),
                "{name}: {:?}",
                set_errors(&pins, &copy)
            );
            let copy = planted(&files, name, |t| {
                t.replacen("\nconcurrency:\n  group: ", "\nconcurrency:\n  group: X", 1)
            });
            refused_by(&set_errors(&pins, &copy), "GROUPS");
        }
        // the end of the opening job's key line (`  <id>:`), past any comment
        let jobs_at = text.find("\njobs:\n").expect("jobs") + 7;
        let mut first_job_end = jobs_at;
        for line in text[jobs_at..].split_inclusive('\n') {
            if plain_key(line.strip_prefix("  ").unwrap_or("#")).is_some() {
                first_job_end += line.len() - 1;
                break;
            }
            first_job_end += line.len();
        }
        for plant in [
            "    concurrency: ADVISORIES",
            "    concurrency:\n      group: Release-${{ github.ref }}",
            "    uses: ./.github/workflows/advisories.yml",
            "    uses: someone/else/.github/workflows/x.yml@0123456789012345678901234567890123456789",
            "    permissions:\n      actions: write",
            "    permissions:\n      issues: write",
            "    env:\n      T: ${{ secrets.ANY }}",
        ] {
            let copy = planted(&files, name, |t| {
                format!("{}\n{plant}{}", &t[..first_job_end], &t[first_job_end..])
            });
            assert_eq!(
                style_errors(name, &copy.iter().find(|(n, _)| n == name).expect(name).1)
                    .iter()
                    .filter(|e| !e.contains("twice in one mapping"))
                    .count(),
                0,
                "{name}: {plant}"
            );
            let pin = if plant.contains("concurrency") {
                "GROUPS"
            } else if plant.contains("uses") {
                "CALLS"
            } else if plant.contains("permissions") {
                "PERMISSIONS"
            } else {
                "EXPRESSIONS"
            };
            refused_by(&set_errors(&pins, &copy), pin);
        }
    }
    // a second declaration at another level, a moved level
    let copy = planted(&files, "docs.yml", |t| {
        t.replacen("\njobs:\n", "\nconcurrency2: x\njobs:\n", 1)
    });
    assert!(
        set_errors(&pins, &copy).is_empty(),
        "a key that is no concurrency"
    );
    // a new trigger of each kind, in each file
    let mut planted_triggers = 0;
    for (name, text) in &files {
        for event in [
            "  workflow_run:\n    workflows: [ci]\n    types: [completed]",
            "  workflow_call:",
            "  repository_dispatch:",
            "  workflow_dispatch:\n    inputs:\n      x:\n        type: string",
        ] {
            let key = event.lines().next().expect("a key");
            if text.contains(&format!("\n{key}")) {
                continue;
            }
            // after the `on:` line, a comment on it (a suppression, #1340) or none
            let copy = planted(&files, name, |t| {
                let at = t.find("\non:").expect("on") + 1;
                let end = at + t[at..].find('\n').expect("a line") + 1;
                format!("{}{event}\n{}", &t[..end], &t[end..])
            });
            refused_by(&set_errors(&pins, &copy), "TRIGGERS");
            planted_triggers += 1;
        }
    }
    assert!(planted_triggers >= 30, "{planted_triggers}");
    // a job that states no permissions in a workflow that states none
    let copy = planted(&files, "docs.yml", |t| {
        t.replacen("permissions:\n  contents: read\n", "", 1)
    });
    let errors = set_errors(&pins, &copy);
    refused_by(&errors, "PERMISSIONS");
    assert!(
        errors
            .iter()
            .any(|e| e.contains("the repository's default")),
        "{errors:?}"
    );
}

/// The literal text a group's name opens with, up to its earliest expression.
fn head(value: &str) -> &str {
    value.find("${{").map_or(value, |at| &value[..at])
}

#[test]
fn no_two_files_groups_can_meet_whatever_their_expressions_give_1034() {
    // Every workflow's groups, the judge's two read from their text as the pinned ones are.
    let read_groups: Vec<Row> = every_workflow()
        .iter()
        .flat_map(|(file, text)| groups(file, &key_paths(text)))
        .collect();
    let groups: Vec<(&str, &str)> = read_groups
        .iter()
        .filter(|(_, p, _)| p.ends_with("concurrency") || p.ends_with("concurrency/group"))
        .map(|(f, _, v)| (f.as_str(), v.as_str()))
        .collect();
    assert!(groups.len() >= 12, "{groups:?}");
    for (a, x) in &groups {
        assert!(
            !head(x).is_empty(),
            "{a}: a group opening with an expression: {x}"
        );
        for (b, y) in &groups {
            if a != b {
                let (hx, hy) = (head(x), head(y));
                let whole = |h: &str, v: &str| h.len() == v.len();
                assert!(
                    !(hy.starts_with(hx) && !whole(hx, x)
                        || hx.starts_with(hy) && !whole(hy, y)
                        || x == y),
                    "{a}'s group {x:?} and {b}'s {y:?} can name one group"
                );
            }
        }
    }
}

#[test]
fn a_step_added_to_a_job_holding_a_grant_or_a_secret_is_refused_by_holders_1034() {
    let files = files();
    let pins = pins();
    let holders = pinned(&pins, "HOLDERS");
    assert!(holders.len() >= 8, "{holders:?}");
    for (file, job, _) in &holders {
        let id = job.strip_prefix("jobs/").expect("a job");
        let copy = planted(&files, file, |t| {
            let key = format!("\n  {id}:\n");
            let at = t.find(&key).expect("the job") + key.len();
            format!("{}    env:\n      X: gh run cancel\n{}", &t[..at], &t[at..])
        });
        refused_by(&set_errors(&pins, &copy), "HOLDERS");
    }
    // the fold's own plant: a step that cancels a run, in a job whose grant already stands
    let copy = planted(&files, "nightly.yml", |t| {
        t.replacen(
            "    steps:\n",
            "    steps:\n      - name: x\n        run: gh run cancel 1\n",
            1,
        )
    });
    let errors = set_errors(&pins, &copy);
    refused_by(&errors, "HOLDERS");
    // the step holds no expression: beside HOLDERS only the later steps' expressions, moved
    // one index down, are named
    assert!(
        errors
            .iter()
            .all(|e| e.starts_with("HOLDERS: ") || e.starts_with("EXPRESSIONS: ")),
        "{errors:?}"
    );
}

#[test]
fn the_hand_chosen_secrets_are_rows_of_the_pinned_expressions_1034() {
    let pins = pins();
    let expressions_pinned = pinned(&pins, "EXPRESSIONS");
    for row in &pinned(&pins, "SECRETS") {
        assert!(
            expressions_pinned.contains(row),
            "{row:?} is no row of EXPRESSIONS"
        );
    }
    // a string's `}}` does not close its expression; an unclosed one runs to the value's end
    let pair = |v: &str| vec![("jobs/a/env/X".to_owned(), v.to_owned())];
    let texts = |v: &str| -> Vec<String> {
        expressions("f", &pair(v))
            .into_iter()
            .map(|(_, _, e)| e)
            .collect()
    };
    assert_eq!(
        texts("a ${{ '}}' || secrets.X }} b"),
        ["${{ '}}' || secrets.X }}"]
    );
    assert_eq!(
        texts("${{ 'it''s }}' }}${{ x"),
        ["${{ 'it''s }}' }}", "${{ x"]
    );
    // a conditional's whole value, delimited or bare
    let cond = vec![("jobs/a/steps/[0]/if".to_owned(), "always()".to_owned())];
    assert_eq!(expressions("f", &cond).len(), 1);
}

#[test]
fn the_re_reads_secret_and_token_spellings_are_refused_by_expressions_1034() {
    let files = files();
    let pins = pins();
    for spelling in ["${{ toJSON(secrets) }}", "${{ github['token'] }}"] {
        let copy = planted(&files, "docs.yml", |t| {
            format!("{t}  leak:\n    runs-on: ubuntu-latest\n    env:\n      ALL: {spelling}\n    steps:\n      - run: true\n")
        });
        let errors = set_errors(&pins, &copy);
        refused_by(&errors, "EXPRESSIONS");
        assert!(
            errors.iter().any(|e| e.contains(spelling)),
            "{spelling}: {errors:?}"
        );
    }
}

/// The functions of the platform's expressions page, the contexts a workflow names, and the
/// forms an expression reads a value by.
const FUNCTIONS: [&str; 13] = [
    "contains",
    "startsWith",
    "endsWith",
    "format",
    "join",
    "toJSON",
    "fromJSON",
    "hashFiles",
    "case",
    "success",
    "always",
    "cancelled",
    "failure",
];
const CONTEXTS: [&str; 12] = [
    "github", "env", "vars", "job", "jobs", "steps", "runner", "secrets", "strategy", "matrix",
    "needs", "inputs",
];

/// Generated expressions over every function, context and form, each planted where the
/// platform reads one (a job's `env`, a step's `with`, a run block, a conditional with and
/// without delimiters, a folded block split over two lines), and every pinned expression
/// changed by one character: each RED by `EXPRESSIONS` (the differential under the lane's logs
/// runs the same through a real parser in every emitter style).
#[test]
fn every_added_or_changed_expression_is_refused_by_expressions_1034() {
    let files = files();
    let pins = pins();
    let mut forms = Vec::new();
    for c in CONTEXTS {
        forms.push(format!("{c}.token"));
        forms.push(format!("{c}['token']"));
        forms.push(format!("{c}.*.name"));
        for f in FUNCTIONS {
            forms.push(format!("{f}({c})"));
        }
    }
    let mut planted_count = 0;
    for form in &forms {
        for site in [
            format!("    env:\n      X: ${{{{ {form} }}}}\n    steps:\n      - run: true\n"),
            format!("    steps:\n      - uses: a/b@0123456789012345678901234567890123456789\n        with:\n          x: pre-${{{{ {form} }}}}\n"),
            format!("    steps:\n      - run: |\n          echo ${{{{ {form} }}}}\n"),
            format!("    steps:\n      - run: >\n          echo ${{{{\n          {form} }}}}\n"),
            format!("    if: ${{{{ {form} }}}}\n    steps:\n      - run: true\n"),
            format!("    steps:\n      - if: {form}\n        run: true\n"),
        ] {
            let copy = planted(&files, "docs.yml", |t| {
                format!("{t}  planted:\n    runs-on: ubuntu-latest\n{site}")
            });
            let name = &copy.iter().find(|(n, _)| n == "docs.yml").expect("docs").1;
            assert_eq!(style_errors("docs.yml", name), Vec::<String>::new(), "{site}");
            refused_by(&set_errors(&pins, &copy), "EXPRESSIONS");
            planted_count += 1;
        }
    }
    assert!(planted_count >= 1_000, "{planted_count}");
    // every pinned expression of every file changed by one character
    let mut changed = 0;
    for (file, text) in &files {
        let pairs = key_paths(text);
        for (_, path, expr) in expressions(file, &pairs) {
            if path.ends_with("/if") && !expr.contains("${{") && expr.is_empty() {
                continue;
            }
            let Some(at) = text.find(expr.lines().next().unwrap_or(&expr)) else {
                continue;
            };
            let copy = planted(&files, file, |t| {
                let mut s = t.to_owned();
                let first = expr.lines().next().unwrap_or(&expr);
                let mid = at + first.len().min(4);
                let mid = (mid..=at + first.len())
                    .find(|m| s.is_char_boundary(*m))
                    .unwrap_or(at);
                s.insert(mid, 'q');
                s
            });
            let errors = set_errors(&pins, &copy);
            if errors.is_empty() {
                panic!("{file} {path}: {expr:?} changed passed");
            }
            refused_by(&errors, "EXPRESSIONS");
            changed += 1;
        }
    }
    assert!(changed >= 300, "{changed}");
}

/// The fold's own three plants: an expression split over a folded block's lines (read joined,
/// as the parser folds it), a matrix value that is an expression, a conditional as a bare word;
/// each RED by `EXPRESSIONS`. A matrix value with no `${{` read by an expression already pinned
/// is no expression: the platform evaluates the expression that reads it, and the value is its
/// result's data (the stated bound of the lane record, its own assertion here).
#[test]
fn the_folds_own_plants_are_refused_or_stated_1034() {
    let files = files();
    let pins = pins();
    let folded = planted(&files, "docs.yml", |t| {
        format!("{t}  planted:\n    runs-on: ubuntu-latest\n    steps:\n      - run: >-\n          echo ${{{{ secrets.\n          ANY }}}}\n")
    });
    let errors = set_errors(&pins, &folded);
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with("EXPRESSIONS: ") && e.contains("${{ secrets. ANY }}")),
        "{errors:?}"
    );
    let matrix = planted(&files, "features.yml", |t| {
        t.replacen(
            "storage, app-layer]",
            "storage, app-layer, '${{ secrets.ANY }}']",
            1,
        )
    });
    refused_by(&set_errors(&pins, &matrix), "EXPRESSIONS");
    let bare = planted(&files, "docs.yml", |t| {
        t.replacen("    steps:\n", "    if: true\n    steps:\n", 1)
    });
    refused_by(&set_errors(&pins, &bare), "EXPRESSIONS");
    // stated: a word with no `${{` added to a matrix an expression reads
    let data = planted(&files, "features.yml", |t| {
        t.replacen("storage, app-layer]", "storage, app-layer, secrets.ANY]", 1)
    });
    assert!(
        set_errors(&pins, &data).is_empty(),
        "a matrix value with no expression is now judged: move the bound out of the lane record"
    );
}

/// The pin files and the workflows are one to one: a workflow added with no pin file, a pin
/// file whose workflow is gone, a pin file taken away and two workflows of one stem are each
/// refused by `PIN FILES`; and a row moved to another workflow's pin file is refused by its set.
#[test]
fn a_workflow_with_no_pin_file_and_a_pin_file_with_no_workflow_are_refused_1034() {
    let files = files();
    let pins = pins();
    let docs = files
        .iter()
        .find(|(n, _)| n == "docs.yml")
        .expect("docs")
        .1
        .clone();
    // a workflow with no pin file
    let mut added = files.clone();
    added.push(("docs-copy.yml".to_owned(), docs.clone()));
    let errors = set_errors(&pins, &added);
    refused_by(&errors, "PIN FILES");
    assert!(
        errors
            .iter()
            .any(|e| e.contains("docs-copy.yml has no pin file")),
        "{errors:?}"
    );
    // a pin file with no workflow
    let mut gone = pins.clone();
    gone.push(("gone.yml".to_owned(), Vec::new()));
    let errors = set_errors(&gone, &files);
    refused_by(&errors, "PIN FILES");
    assert!(
        errors
            .iter()
            .any(|e| e.contains("workflow_pins/gone.pins` pins no workflow")),
        "{errors:?}"
    );
    // a workflow's pin file taken away: refused by name, beside each row it held
    let without: Vec<PinFile> = pins
        .iter()
        .filter(|(w, _)| w != "msrv.yml")
        .cloned()
        .collect();
    let errors = set_errors(&without, &files);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("msrv.yml has no pin file")),
        "{errors:?}"
    );
    refused_by(&errors, "TRIGGERS");
    // two workflows of one stem
    let mut twice = files.clone();
    twice.push(("docs.yaml".to_owned(), docs));
    let errors = set_errors(&pins, &twice);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("two workflows of the stem \"docs\"")),
        "{errors:?}"
    );
    // a row moved from one workflow's pin file to another's: its set refuses both places
    let mut moved = pins;
    let from = moved
        .iter()
        .position(|(w, _)| w == "msrv.yml")
        .expect("msrv");
    let row = moved[from].1.pop().expect("a row");
    let to = moved
        .iter()
        .position(|(w, _)| w == "docs.yml")
        .expect("docs");
    moved[to]
        .1
        .push((row.0.clone(), ("docs.yml".to_owned(), row.1 .1, row.1 .2)));
    let errors = set_errors(&moved, &files);
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with(&format!("{}: a row the workflows hold", row.0))),
        "{errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with(&format!("{}: a row the pin holds", row.0))),
        "{errors:?}"
    );
    // the folder's entries: a `<stem>.pins` file and nothing else
    assert_eq!(pin_stem("ci.pins", true), Some("ci"));
    for (name, is_file) in [
        ("ci.txt", true),
        (".pins", true),
        ("ci.pins", false),
        ("ci.pins.bak", true),
    ] {
        assert_eq!(pin_stem(name, is_file), None, "{name}");
    }
}

/// A line of a pin file is a row or a refusal naming its file and line: a set that is no pinned
/// set, a line of one word, a path or a value that is no JSON string, a third text; a comment
/// and an empty line are no rows; an escape is read as JSON reads it.
#[test]
fn a_pin_files_line_is_a_row_or_is_refused_by_its_file_and_line_1034() {
    let (rows, errors) = pin_rows(
        "x.pins",
        "x.yml",
        "# a comment\n\nEXPRESSIONS \"jobs/a/if\" \"${{ a\\u002eb }}\"\nTRIGGERS \"on\" \"\"\n",
    );
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(
        rows,
        [
            (
                "EXPRESSIONS".to_owned(),
                (
                    "x.yml".to_owned(),
                    "jobs/a/if".to_owned(),
                    "${{ a.b }}".to_owned()
                )
            ),
            (
                "TRIGGERS".to_owned(),
                ("x.yml".to_owned(), "on".to_owned(), String::new())
            ),
        ]
    );
    for (line, words) in [
        ("TOKENS \"on\" \"push\"", "is no pinned set"),
        ("TRIGGERS", "no set, path and value"),
        ("TRIGGERS on push", "not a path and a value"),
        ("TRIGGERS \"on\"", "not a path and a value"),
        ("TRIGGERS \"on\" \"push\" \"x\"", "not a path and a value"),
        ("TRIGGERS \"on\" \"push", "not a path and a value"),
    ] {
        let (rows, errors) = pin_rows("x.pins", "x.yml", &format!("# a\n{line}\n"));
        assert!(rows.is_empty(), "{line}");
        assert_eq!(errors.len(), 1, "{line}: {errors:?}");
        assert!(
            errors[0].starts_with("tests/workflow_pins/x.pins:2: ") && errors[0].contains(words),
            "{line}: {errors:?}"
        );
    }
}

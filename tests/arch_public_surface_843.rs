//! The public surface is a checked-in text, and it moves with the sources (#843).
//!
//! `cargo-semver-checks` has no lint for a parameter, a field or a return whose type
//! changes, so the required `semver` check passes such a change green.
//! `docs/public-surface.txt` holds every item the sources declare `pub`, and every macro
//! with its body, one a line with its whole signature, written by `.github/scripts/public_surface.py` from the sources
//! alone (no compiler: it runs on the stable toolchain the Test Suite uses, and on none);
//! `checks`' plan step runs `--check` and the script's tests on every pull request,
//! so a pull request that retypes a door carries the moved line in its own diff.
//!
//! The script is the snapshot's one writer and its whole reader. This guard is the Rust
//! suite's reading of the same file, by another route, so that a run that reaches no plan
//! step (a push, a dispatch, a local `cargo test`) still refuses a stale snapshot:
//!
//! - every line is four cells, the lines are sorted, the header is the script's;
//! - every item of the snapshot stands in its file's source, the white space folded as the
//!   script folds it: a signature retyped in the source and not in the snapshot is a line
//!   the source no longer holds;
//! - the `pub fn` lines of each file the snapshot names are as many as the snapshot's
//!   function lines for it: a function added or removed without the snapshot is a count
//!   that differs;
//! - ci.yml's plan step runs the check and the script's tests, before the docs-only exit.
//!
//! The failure names the one command that writes the file:
//! `python3 -B .github/scripts/public_surface.py`.
//!
//! What it does not see, stated: an item other than a function added without the snapshot
//! (the script's `--check` sees it, on every pull request); a file the snapshot does not
//! name; and the script's own stated bound (an item written `pub`, not an item a caller
//! can reach; a signature a macro writes; a type's meaning behind an unchanged name).
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use std::collections::BTreeMap;

const SNAPSHOT: &str = "docs/public-surface.txt";
const SCRIPT: &str = ".github/scripts/public_surface.py";
const CI: &str = ".github/workflows/ci.yml";
const REGENERATE: &str = "python3 -B .github/scripts/public_surface.py";
const HEADER: &str =
    "# The public surface: every item the sources declare `pub`, and every macro with its body, one a line (#843).\n\
# Written by `python3 -B .github/scripts/public_surface.py`; never edited by hand.\n\
# Cells, tab-separated: file under src/, container, attributes, item.\n";

/// The snapshot's lines as (file, container, attributes, item).
fn lines(snapshot: &str) -> Vec<[&str; 4]> {
    snapshot
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let cells: Vec<&str> = line.split('\t').collect();
            <[&str; 4]>::try_from(cells)
                .unwrap_or_else(|_| panic!("{SNAPSHOT}: a line of other than four cells: {line}"))
        })
        .collect()
}

/// The text as the script folds an item: comments dropped, white space folded, a comma
/// before a closing bracket and the space inside brackets dropped.
fn fold(text: &str) -> String {
    let mut uncommented = String::with_capacity(text.len());
    for line in text.lines() {
        // a `//` outside a literal ends the line's code; inside one it is rare enough in a
        // signature that the cut is harmless here (the bodies cut short are never searched)
        let code = line.find("//").map_or(line, |at| &line[..at]);
        uncommented.push_str(code);
        uncommented.push('\n');
    }
    let spaced: Vec<&str> = uncommented.split_whitespace().collect();
    let one = spaced.join(" ");
    let chars: Vec<char> = one.chars().collect();
    let mut out = String::with_capacity(one.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        let after = chars.get(i + 2).copied();
        let closes = |c: Option<char>| matches!(c, Some(')' | ']' | '>' | '}'));
        if c == ',' && (closes(next) || (next == Some(' ') && closes(after))) {
            // `, )` and `,)` read `)`
            if next == Some(' ') {
                i += 1;
            }
        } else if c == ' ' && matches!(next, Some(')' | ']')) {
            // ` )` reads `)`
        } else if c == ' ' && matches!(out.chars().next_back(), Some('(' | '[' | '<')) {
            // `( ` reads `(`
        } else {
            out.push(c);
        }
        i += 1;
    }
    out
}

fn is_function(item: &str) -> bool {
    let mut rest = item.strip_prefix("pub ").unwrap_or("");
    for word in ["const ", "async ", "unsafe ", "extern "] {
        rest = rest.strip_prefix(word).unwrap_or(rest);
    }
    rest.starts_with("fn ")
}

/// The lines of a source that open a `pub fn`.
fn written_functions(source: &str) -> usize {
    source
        .lines()
        .filter(|line| is_function(line.trim_start()))
        .count()
}

fn refusals(snapshot: &str, source_of: &dyn Fn(&str) -> String) -> Vec<String> {
    let mut errors = Vec::new();
    if !snapshot.starts_with(HEADER) {
        errors.push(format!("{SNAPSHOT}: the header is not the script's"));
    }
    let body: Vec<&str> = snapshot.lines().filter(|l| !l.starts_with('#')).collect();
    if body.windows(2).any(|pair| pair[0] > pair[1]) {
        errors.push(format!("{SNAPSHOT}: the lines are not sorted"));
    }
    let mut by_file: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for [file, _, _, item] in lines(snapshot) {
        by_file.entry(file).or_default().push(item);
    }
    for (file, items) in &by_file {
        let source = source_of(file);
        let folded = fold(&source);
        for item in items {
            if !folded.contains(&fold(item)) {
                errors.push(format!("src/{file} no longer holds `{item}`"));
            }
        }
        let held = items.iter().filter(|item| is_function(item)).count();
        let written = written_functions(&source);
        if held != written {
            errors.push(format!(
                "src/{file} writes {written} `pub fn` lines and the snapshot holds {held}"
            ));
        }
    }
    errors
}

#[test]
fn the_snapshot_is_the_sources_public_surface_843() {
    let snapshot = arch_support::read(SNAPSHOT);
    let errors = refusals(&snapshot, &|file| {
        arch_support::read(&format!("src/{file}"))
    });
    assert!(
        errors.is_empty(),
        "{SNAPSHOT} is not the sources' public surface ({} lines differ). A public item was \
         added, removed or retyped: if that is the change you mean, run `{REGENERATE}` and \
         commit {SNAPSHOT} with it; the diff of that file is the change a caller sees.\n{}",
        errors.len(),
        errors.join("\n")
    );
    let count = lines(&snapshot).len();
    assert!(count > 4000, "the snapshot holds {count} lines");
    // doors every release has had, each with its whole signature
    for item in [
        "pub fn from_binary(bin: &[u8]) -> Result<Self>",
        "pub fn merge_bump(&mut self, bump: MerklePath) -> usize",
        "pub fn find_transaction_for_signing(&self, txid: Txid) -> Result<Option<Transaction>>",
    ] {
        assert!(
            lines(&snapshot).iter().any(|cells| cells[3] == item),
            "the snapshot holds no `{item}`"
        );
    }
}

/// Each change the semver tool has no lint for, planted on a sample source beside its
/// unchanged snapshot, is refused; and the same source under its own snapshot passes.
#[test]
fn a_retype_without_the_snapshot_is_refused_843() {
    let source = "pub struct Door {\n    pub width: u32,\n    depth: u32,\n}\n\nimpl Door {\n    \
                  /// Opens.\n    pub fn open(\n        &self,\n        by: u32, // how far\n    ) \
                  -> Result<u32> {\n        Ok(by)\n    }\n}\n";
    let snapshot = format!(
        "{HEADER}a.rs\t\t\tpub struct Door\n\
         a.rs\timpl Door\t\tpub fn open(&self, by: u32) -> Result<u32>\n\
         a.rs\tstruct Door\t\tpub width: u32\n"
    );
    let read = |text: &str| {
        let text = text.to_owned();
        refusals(&snapshot, &move |_| text.clone())
    };
    assert_eq!(read(source), Vec::<String>::new());
    for (what, from, to, refusal) in [
        (
            "a parameter retyped",
            "by: u32, //",
            "by: u64, //",
            "no longer holds `pub fn open(&self, by: u32) -> Result<u32>`",
        ),
        (
            "a return retyped",
            "-> Result<u32>",
            "-> Result<u64>",
            "no longer holds `pub fn open",
        ),
        (
            "a field retyped",
            "pub width: u32",
            "pub width: u64",
            "no longer holds `pub width: u32`",
        ),
        (
            "a receiver changed",
            "&self,",
            "&mut self,",
            "no longer holds `pub fn open",
        ),
        (
            "a function removed",
            "pub fn open(",
            "fn open(",
            "writes 0 `pub fn` lines and the snapshot holds 1",
        ),
    ] {
        assert!(source.contains(from), "{what}");
        let found = read(&source.replace(from, to));
        assert!(
            found.iter().any(|e| e.contains(refusal)),
            "{what}: {found:?}"
        );
    }
    let added = format!("{source}pub fn close(door: Door) {{}}\n");
    assert_eq!(
        read(&added),
        ["src/a.rs writes 2 `pub fn` lines and the snapshot holds 1"]
    );
    // the snapshot's own shape
    let unsorted =
        snapshot.replace("a.rs\t\t\tpub struct Door\n", "") + "a.rs\t\t\tpub struct Door\n";
    assert!(refusals(&unsorted, &|_| source.to_owned())
        .iter()
        .any(|e| e.contains("not sorted")));
    let headless = snapshot.replace("never edited by hand", "edited");
    assert!(refusals(&headless, &|_| source.to_owned())
        .iter()
        .any(|e| e.contains("header")));
}

/// The plan step runs the check on every pull request, before the plan and its docs-only exit,
/// and `scripts-tests` the script's tests on every event `checks` runs on, each failing its
/// step; the script writes and reads the one path, and its failure names the command.
#[test]
fn the_plan_step_holds_the_snapshot_on_every_pull_request_843() {
    let ci = arch_support::read(CI);
    let errors = plan_refusals(&ci);
    assert_eq!(errors, Vec::<String>::new());

    let check = "          python3 -B .github/scripts/public_surface.py --check\n";
    let tests =
        "          python3 -B -m unittest discover -s .github/scripts -p 'test_public_surface.py'\n";
    for (what, planted, refusal) in [
        ("the check without `--check`", ci.replace(check, "          python3 -B .github/scripts/public_surface.py\n"), "does not run"),
        ("the check absorbed", ci.replace(check, &check.replace("--check\n", "--check || true\n")), "does not run"),
        ("the check removed", ci.replace(check, ""), "does not run"),
        ("the tests removed", ci.replace(tests, ""), "does not run"),
        (
            "the check moved behind the plan",
            ci.replace(check, "").replace(
                "          python3 -B .github/scripts/affected_tests.py plan --range HEAD^1..HEAD --runs \"$runs\" --output \"$RUNNER_TEMP/affected.json\"\n",
                &format!("          python3 -B .github/scripts/affected_tests.py plan --range HEAD^1..HEAD --runs \"$runs\" --output \"$RUNNER_TEMP/affected.json\"\n{check}"),
            ),
            "does not run",
        ),
    ] {
        assert_ne!(planted, ci, "{what}: the plant changed nothing");
        let found = plan_refusals(&planted);
        assert!(found.iter().any(|e| e.contains(refusal)), "{what}: {found:?}");
    }

    let script = arch_support::read(SCRIPT);
    assert!(script.contains(&format!("SNAPSHOT = \"{SNAPSHOT}\"")));
    assert!(script.contains(&format!("REGENERATE = \"{REGENERATE}\"")));
    assert!(script.contains("`{REGENERATE}` and commit {SNAPSHOT}"));
}

/// The lines of the step of `scripts-tests` that runs the scripts' own tests, each trimmed.
fn scripts_tests_step(ci: &str) -> Vec<&str> {
    let Some(start) = ci.find("\n  scripts-tests:\n").and_then(|job| {
        ci[job..]
            .find("      - name: Run the scripts' own tests\n")
            .map(|at| job + at)
    }) else {
        return Vec::new();
    };
    let step = &ci[start..];
    let end = [
        step[1..].find("\n      - "),
        step[1..].find("\n  # "),
        step[1..].find("\n\n  "),
    ]
    .into_iter()
    .flatten()
    .min()
    .map_or(step.len(), |at| at + 1);
    step[..end].lines().map(str::trim).collect()
}

fn plan_refusals(ci: &str) -> Vec<String> {
    // `checks`' plan step: the name `lint` and `semver` give their plan steps too, so it is
    // found inside the job
    let Some(start) = ci.find("\n  checks:\n").and_then(|job| {
        ci[job..]
            .find("      - name: Plan whether the change is docs only\n")
            .map(|at| job + at)
    }) else {
        return vec!["ci.yml: no plan step in the job `checks`".to_owned()];
    };
    let step = &ci[start..];
    let end = step[1..]
        .find("\n      - name: ")
        .map_or(step.len(), |at| at + 1);
    let lines: Vec<&str> = step[..end].lines().map(str::trim).collect();
    let at = |whole: &str| lines.iter().position(|line| *line == whole);
    let check = at("python3 -B .github/scripts/public_surface.py --check");
    // the script's tests run in `scripts-tests`, beside `checks` on every event, with no
    // docs-only exit, under the one context `checks` (#1773)
    let scripts = scripts_tests_step(ci);
    let tests = scripts.iter().any(|line| {
        *line == "python3 -B -m unittest discover -s .github/scripts -p 'test_public_surface.py'"
    }) && scripts.contains(&"set -euo pipefail");
    let plan = lines
        .iter()
        .position(|line| line.contains("affected_tests.py plan"));
    let strict = at("set -euo pipefail").is_some();
    match (check, plan) {
        (Some(check), Some(plan)) if strict && tests && check < plan => Vec::new(),
        _ => vec![format!(
            "ci.yml: the plan step does not run `{REGENERATE} --check` and the script's tests, \
             each whole on a line of its own under `set -euo pipefail`, before the plan: a pull \
             request could retype a door with the snapshot left as it was"
        )],
    }
}

/// Whether the file's code declares a `pub` item: read through the shared scanner, which skips
/// each item under `#[cfg(test)]` to its end and reads on after it, so a public item after a
/// gated `use` or a test module is seen.
fn declares_pub_item(source: &arch_support::Source) -> bool {
    const ITEMS: &[&str] = &[
        "fn", "async", "const", "struct", "enum", "trait", "type", "static", "unsafe", "mod",
        "use", "union", "extern",
    ];
    source
        .tokens()
        .windows(2)
        .any(|w| !w[0].literal && w[0].text == "pub" && ITEMS.contains(&w[1].text))
}

fn normalize_rel(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn unlisted_pub_file_refusals(snapshot: &str, sources: &[arch_support::Source]) -> Vec<String> {
    let listed: std::collections::BTreeSet<String> = lines(snapshot)
        .into_iter()
        .map(|cells| normalize_rel(cells[0]))
        .collect();
    let mut errors = Vec::new();
    for src in sources {
        let Some(rel) = src.path.strip_prefix("src/") else {
            continue;
        };
        if rel.ends_with("_tests.rs") || rel.starts_with("send_rule") {
            continue;
        }
        if !listed.contains(rel) && declares_pub_item(src) {
            errors.push(format!(
                "src/{rel} declares public items not recorded in {SNAPSHOT}; run `{REGENERATE}`"
            ));
        }
    }
    errors
}

/// Every production `src/` file declaring `pub` items is recorded in `docs/public-surface.txt`:
/// closes the blind spot where a newly added `src/` file was missed by the per-listed-file scan.
#[test]
fn every_src_file_declaring_public_items_is_in_the_snapshot_843() {
    let snapshot = arch_support::read(SNAPSHOT);
    let errors = unlisted_pub_file_refusals(&snapshot, &arch_support::sources());
    assert!(errors.is_empty(), "{}", errors.join("\n"));

    // Planted: each a new src/ file whose one public item is unrecorded, which must be refused.
    let plants = [
        ("plain", "pub trait PlantedPublicDoor {}\n"),
        (
            "after a gated module declared by name",
            "#[cfg(test)]\nmod t;\npub trait PlantedPublicDoor {}\n",
        ),
        (
            "after a gated `use`",
            "#[cfg(test)]\nuse std::fmt;\npub fn planted_door() {}\n",
        ),
        (
            "after a test module",
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\npub struct PlantedDoor;\n",
        ),
        ("a static", "pub static PLANTED: u8 = 0;\n"),
    ];
    let mut passed = Vec::new();
    for (what, text) in plants {
        let planted = [arch_support::Source {
            path: "src/auth/utils/planted_new_pub_surface.rs".to_owned(),
            text: text.to_owned(),
        }];
        let planted_errors = unlisted_pub_file_refusals(&snapshot, &planted);
        if !(planted_errors.len() == 1
            && planted_errors[0].contains("src/auth/utils/planted_new_pub_surface.rs"))
        {
            passed.push(what);
        }
    }
    assert!(
        passed.is_empty(),
        "plants the check did not refuse: {passed:?}"
    );
}

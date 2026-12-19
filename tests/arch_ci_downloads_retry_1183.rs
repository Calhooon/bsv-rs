//! Every `curl` of a workflow is one of a few exact spellings, each retried and bounded (#1183).
//!
//! A required gate failed twice on 2026-12-16 with no tool run: a download of its pinned tool from
//! the code host answered 504 after two minutes (the merge queue's run 49926818247, gate `secrets`;
//! the pull request run 49934388644, gates `workflows` and `zizmor`). A failed fetch is no verdict
//! on the change under test, so no fetch of a workflow fails on one bad answer.
//!
//! The rule leaves nothing to read: every `curl` of `.github/workflows/*.yml` (and
//! `.github/actions/**`, when that folder exists) is, byte for byte from the word `curl`, one of
//! the spellings of [`SPELLINGS`], each listed with why it is right, and after it stand only its
//! output file (where the spelling ends in `-o `) and one address, then the end of the command.
//! So a bound of zero, a flag repeated after the spelling, a flag in a variable, a trailing
//! comment, a `&` and a flag nobody listed are each refused for what they are: text that is not a
//! listed spelling. A fetch is any word whose last path part is `curl` or `wget` (`curl`,
//! `/usr/bin/curl`, `"$RUNNER_TEMP/bin/curl"`; an address excepted), wherever it stands (after
//! `if`, inside `$(`, after `;`, `&&` or `|`); a line continued by `\` is joined to the next
//! first, a YAML comment line skipped. The tree writes `curl` bare as its command's first word
//! and the spellings begin with that word, so a `curl` called by its path, escaped by `\`, or run
//! through another word (`command`, `env`, `exec`, `xargs`) is refused with its file and line. A
//! fetch of a tool, the `curl` whose next command (blank lines skipped) is a `sha256sum -c` of
//! what it wrote, is in the one spelling [`TOOL_FETCH`]. `wget` is refused: one tool fetches,
//! held by one rule. What this file does not hold: a fetch by another program (`gh`, `python3`,
//! `go build`'s module fetches, an action).
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::{Path, PathBuf};

/// The one spelling of a tool's fetch, up to its output file. `-f` fails on an HTTP error, so the
/// retry sees it; `--retry 3` with `--retry-delay 5` tries four times, five seconds apart;
/// `--retry-all-errors` retries any failure (plain `--retry` takes only a timeout and a few HTTP
/// codes; a reset connection is not among them), and before a retry curl removes what a failed
/// try wrote to its `-o` file (curl's manual, `--retry-all-errors`), while the checksum after it
/// still judges the bytes; `--max-time 60` cuts a stalled try, so the whole is bounded at 255
/// seconds. `--retry-all-errors` arrived in curl 7.71.0; the runner image `ubuntu-24.04` carries
/// 8.5.0 (its `Ubuntu2404-Readme.md`, image 20261129.29.1).
const TOOL_FETCH: &str =
    "curl -fsSL --retry 3 --retry-all-errors --retry-delay 5 --max-time 60 -o ";

/// A spelling: the text from the word `curl` to its first argument that is not a flag, whether
/// an output file follows it, and why it is right.
struct Spelling {
    text: &'static str,
    takes_output: bool,
    why: &'static str,
}

/// Every spelling of `curl` the workflows may use. A new one is added here with its reason.
const SPELLINGS: [Spelling; 3] = [
    Spelling {
        text: TOOL_FETCH,
        takes_output: true,
        why: "a pinned tool's archive, judged by the `sha256sum -c` after it (see `TOOL_FETCH`)",
    },
    Spelling {
        text: "curl -fsS --retry 3 --max-time 60 -o ",
        takes_output: true,
        why: "a read of the registry's index: `-f` fails on an HTTP error, a try is cut at sixty \
              seconds and tried four times; the steps that read it judge what it says and refuse \
              an answer they cannot read",
    },
    Spelling {
        text: "curl -sS --retry 3 --max-time 60 -o /dev/null -w '%{http_code}' -H \"Authorization: Bearer ${GH_TOKEN}\" -H 'Accept: application/vnd.github+json' ",
        takes_output: false,
        why: "a read of one status code from the code host's API: no `-f`, so a 404 is an answer \
              to read, not a failure; retried and bounded as the others; the step refuses a code \
              it does not name",
    },
];

/// The four fetches as they stood before #1183, each with no retry: (file, the line as it was).
const FORMER_BARE: [(&str, &str); 4] = [
    (
        "ci.yml",
        r#"          curl -fsSL -o "$RUNNER_TEMP/shellcheck.tar.xz" "https://github.com/koalaman/shellcheck/releases/download/v${SHELLCHECK_VERSION}/shellcheck-v${SHELLCHECK_VERSION}.linux.x86_64.tar.xz""#,
    ),
    (
        "ci.yml",
        r#"          curl -fsSL -o "$RUNNER_TEMP/actionlint.tar.gz" "https://github.com/rhysd/actionlint/archive/refs/tags/v${ACTIONLINT_VERSION}.tar.gz""#,
    ),
    (
        "ci.yml",
        r#"          curl -fsSL -o "$RUNNER_TEMP/gitleaks.tar.gz" "https://github.com/gitleaks/gitleaks/archive/refs/tags/v${GITLEAKS_VERSION}.tar.gz""#,
    ),
    (
        "docs.yml",
        r#"          curl -fsSL -o "$RUNNER_TEMP/actionlint.tar.gz" "https://github.com/rhysd/actionlint/archive/refs/tags/v${ACTIONLINT_VERSION}.tar.gz""#,
    ),
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        .replace("\r\n", "\n")
}

/// The YAML files under a folder, every depth, sorted.
fn yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            yaml_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "yml" || e == "yaml") {
            out.push(path);
        }
    }
}

/// Every workflow and action file, `(name relative to the root, text)`.
fn workflow_texts() -> Vec<(String, String)> {
    let mut paths = Vec::new();
    yaml_files(&root().join(".github/workflows"), &mut paths);
    yaml_files(&root().join(".github/actions"), &mut paths);
    paths.sort();
    paths
        .into_iter()
        .map(|p| {
            let name = p
                .strip_prefix(root())
                .expect("under the root")
                .display()
                .to_string();
            let text = read(&p);
            (name, text)
        })
        .collect()
}

/// Whether `name`, a path relative to the root as [`workflow_texts`] writes it, is the workflow
/// `file`: its last two parts are `workflows` and `file`, the parts split at either separator, so
/// the lookup finds it where the system writes a path with `\` (Windows) as where it writes `/`.
fn is_workflow(name: &str, file: &str) -> bool {
    let mut parts = name.rsplit(['/', '\\']);
    parts.next() == Some(file) && parts.next() == Some("workflows")
}

/// The logical lines of a text: `(first line number, text)`, a line ending in `\` joined to the
/// next by one space (the next line's indent dropped), a comment line dropped.
fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut open: Option<(usize, String)> = None;
    for (i, line) in text.lines().enumerate() {
        if open.is_none() && line.trim_start().starts_with('#') {
            continue;
        }
        let (start, mut acc) = open.take().unwrap_or((i + 1, String::new()));
        let body = if acc.is_empty() {
            line.trim_end()
        } else {
            line.trim()
        };
        if let Some(head) = body.strip_suffix('\\') {
            acc.push_str(head.trim_end());
            acc.push(' ');
            open = Some((start, acc));
        } else {
            acc.push_str(body);
            out.push((start, acc));
        }
    }
    out.extend(open);
    out
}

/// A byte that parts the words of a shell line: a blank, `(`, `)`, a backtick, `;`, `|` or `&`.
fn parts_words(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'(' | b')' | b'`' | b';' | b'|' | b'&')
}

/// How a fetch tool stands in a line.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Call {
    /// The bare word, first in its command: judged against the spellings.
    Bare,
    /// The word reached by a path (`/usr/bin/curl`, `"$RUNNER_TEMP/bin/curl"`).
    Path,
    /// The word escaped by `\` or run through another word (`command curl`, `env curl`).
    Through,
}

/// Whether the text before a word ends where a command begins: the line's start, a word-parting
/// byte, or a word that runs the next as a command of its own (`if`, `then`, `!`, ...).
fn command_starts(before: &str) -> bool {
    let before = before.trim_end();
    let last = before
        .rsplit(|c: char| c.is_ascii_whitespace())
        .next()
        .unwrap_or("");
    before.is_empty()
        || before.ends_with(['(', '`', ';', '|', '&', '{'])
        || matches!(
            last,
            "if" | "then" | "else" | "elif" | "do" | "while" | "until" | "!"
        )
}

/// Every fetch by `program` in a line: the byte where the name `program` begins and how it is
/// called. A fetch is a word whose last path part, its quotes dropped, is `program` (or `\` and
/// `program`); a word naming a scheme (`https://e.invalid/curl`) is an address, not a fetch.
fn fetches(line: &str, program: &str) -> Vec<(usize, Call)> {
    let mut out: Vec<(usize, Call)> = Vec::new();
    for (at, _) in line.match_indices(program) {
        let start = line[..at]
            .rfind(|c: char| c.is_ascii() && parts_words(c as u8))
            .map_or(0, |i| i + 1);
        let end = line[at..]
            .find(|c: char| c.is_ascii() && parts_words(c as u8))
            .map_or(line.len(), |i| at + i);
        let word = line[start..end].trim_matches(['"', '\'']);
        let last = word.rsplit('/').next().unwrap_or("");
        let escaped = last.strip_prefix('\\') == Some(program);
        if word.contains("://") || (last != program && !escaped) {
            continue;
        }
        let call = if escaped || (word == program && !command_starts(&line[..start])) {
            Call::Through
        } else if word == program {
            Call::Bare
        } else {
            Call::Path
        };
        out.push((at, call));
    }
    out
}

/// One argument: a double-quoted word with no quote or backtick inside, or a bare word of plain
/// characters. Returns what follows it.
fn argument(rest: &str) -> Option<&str> {
    if let Some(inner) = rest.strip_prefix('"') {
        let end = inner.find('"')?;
        let word = &inner[..end];
        return (!word.is_empty() && !word.contains('`') && !word.contains("$("))
            .then(|| &inner[end + 1..]);
    }
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || "/._-:$".contains(c)))
        .unwrap_or(rest.len());
    let word = &rest[..end];
    (!word.is_empty() && !word.starts_with('-') && !word.contains('$')).then(|| &rest[end..])
}

/// After its last argument a command ends: the line's end, `;`, `)`, or a pipe or list operator.
/// A `&` (a command left running), a comment and any further word are refused.
fn ends_command(rest: &str) -> bool {
    rest.is_empty()
        || rest.starts_with(';')
        || rest.starts_with(')')
        || rest.starts_with(" | ")
        || rest.starts_with(" || ")
        || rest.starts_with(" && ")
}

/// Whether the `curl` at the head of `from` is a listed spelling with its output and its address.
fn held(from: &str) -> bool {
    SPELLINGS.iter().any(|s| {
        let Some(rest) = from.strip_prefix(s.text) else {
            return false;
        };
        let rest = if s.takes_output {
            let Some(after) = argument(rest) else {
                return false;
            };
            let Some(after) = after.strip_prefix(' ') else {
                return false;
            };
            after
        } else {
            rest
        };
        argument(rest).is_some_and(ends_command)
    })
}

/// What a workflow's text breaks of the rule, each refusal naming its file and line.
fn refusals(name: &str, text: &str) -> Vec<String> {
    let lines = logical_lines(text);
    let mut out = Vec::new();
    for (k, (at, line)) in lines.iter().enumerate() {
        if !fetches(line, "wget").is_empty() {
            out.push(format!(
                "{name}:{at}: a `wget`: fetch with `curl` in a listed spelling"
            ));
        }
        let curls = fetches(line, "curl");
        for &(p, call) in &curls {
            let refusal = match call {
                Call::Bare if held(&line[p..]) => continue,
                Call::Bare => "a `curl` that is not a listed spelling with its output and one address",
                Call::Path => "a `curl` called by its path: write the bare word `curl`",
                Call::Through => {
                    "a `curl` escaped or run through another word: write `curl` first in its command"
                }
            };
            out.push(format!("{name}:{at}: {refusal}"));
        }
        let checked_next = lines[k + 1..]
            .iter()
            .find(|(_, next)| !next.trim().is_empty())
            .is_some_and(|(_, next)| next.contains("sha256sum -c"));
        if checked_next
            && !curls.is_empty()
            && !curls
                .iter()
                .all(|&(p, _)| line[p..].starts_with(TOOL_FETCH))
        {
            out.push(format!(
                "{name}:{at}: a tool's fetch not in the one spelling `{TOOL_FETCH}`"
            ));
        }
    }
    out
}

#[test]
fn every_curl_of_the_workflows_is_a_listed_spelling_1183() {
    let files = workflow_texts();
    assert!(
        files.iter().any(|(n, _)| n.ends_with("ci.yml")),
        "no workflow read"
    );
    let mut all = Vec::new();
    for (name, text) in &files {
        all.extend(refusals(name, text));
    }
    assert!(all.is_empty(), "{}", all.join("\n"));
    // The list is the tree's: every spelling is used, and the tool fetches number the four.
    for s in &SPELLINGS {
        assert!(
            s.why.split_whitespace().count() > 3,
            "the spelling `{}` carries no reason",
            s.text
        );
        let uses: usize = files
            .iter()
            .flat_map(|(_, t)| logical_lines(t))
            .filter(|(_, l)| l.contains(s.text))
            .count();
        assert!(
            uses > 0,
            "the spelling `{}` is used nowhere: drop it",
            s.text
        );
    }
    let tool_fetches: usize = files
        .iter()
        .map(|(_, t)| t.matches(TOOL_FETCH).count())
        .sum();
    assert!(
        tool_fetches >= FORMER_BARE.len(),
        "the tool fetches are not in the one spelling"
    );
}

#[test]
fn each_former_bare_download_planted_back_is_refused_1183() {
    let files = workflow_texts();
    for (file, former) in FORMER_BARE {
        let (name, text) = files
            .iter()
            .find(|(n, _)| is_workflow(n, file))
            .expect("the workflow");
        let now = former.replacen("curl -fsSL -o ", TOOL_FETCH, 1);
        assert!(
            text.contains(&now),
            "{name}: the fetch `{now}` is not in the file"
        );
        let planted = text.replacen(&now, former, 1);
        let found = refusals(name, &planted);
        assert!(
            found.iter().any(|r| r.contains("not a listed spelling")),
            "{name}: `{former}` planted back is not refused: {found:?}"
        );
    }
}

#[test]
fn a_workflow_is_found_by_its_path_written_with_either_separator_1183() {
    for name in [
        ".github/workflows/ci.yml",
        r".github\workflows\ci.yml",
        r".github/workflows\ci.yml",
    ] {
        assert!(
            is_workflow(name, "ci.yml"),
            "`{name}` is not found as ci.yml"
        );
    }
    for name in [
        r".github\workflows\xci.yml",
        r".github\notworkflows\ci.yml",
        r".github\workflows\ci.yml\x.yml",
        "ci.yml",
    ] {
        assert!(!is_workflow(name, "ci.yml"), "`{name}` is taken for ci.yml");
    }
}

#[test]
fn respelled_fetches_are_refused_and_a_continued_line_is_read_whole_1183() {
    let check = "\n          echo \"${X_SHA256}  x\" | sha256sum -c -\n";
    let index = "curl -fsS --retry 3 --max-time 60 -o";
    let cases: Vec<(&str, String, bool)> = vec![
        (
            "a try bounded at zero",
            "          curl -fsS --retry 3 --max-time 0 -o x https://e.invalid/x\n".to_owned(),
            false,
        ),
        (
            "retry flags in a trailing comment",
            "          curl -fsS https://e.invalid/x # --retry 3 --max-time 60\n".to_owned(),
            false,
        ),
        (
            "a listed spelling with a trailing comment",
            format!("          {index} x https://e.invalid/x # read\n"),
            false,
        ),
        (
            "a listed spelling left running by `&`",
            format!("          {index} x https://e.invalid/x &\n"),
            false,
        ),
        (
            "a flag repeated after the spelling, the last one obeyed",
            format!("          {index} x --retry 0 https://e.invalid/x\n"),
            false,
        ),
        (
            "a flag repeated before the output",
            "          curl -fsS --retry 3 --max-time 60 --retry 0 -o x https://e.invalid/x\n"
                .to_owned(),
            false,
        ),
        (
            "flags in a variable",
            "          curl $CURL_FLAGS -o x \"https://e.invalid/x\"\n".to_owned(),
            false,
        ),
        (
            "an unlisted `curl` after a `;` with no space",
            "          true;curl -fsS https://e.invalid/x\n".to_owned(),
            false,
        ),
        (
            "a curl behind `env`",
            "          env FOO=1 curl -fsS https://e.invalid/x\n".to_owned(),
            false,
        ),
        (
            "a retry count from a variable",
            "          curl -fsS --retry \"$N\" --max-time 60 -o x https://e.invalid/x\n".to_owned(),
            false,
        ),
        (
            "a retry of zero",
            "          curl -fsS --retry 0 --max-time 60 -o x https://e.invalid/x\n".to_owned(),
            false,
        ),
        (
            "a retry with no bound",
            "          curl -fsS --retry 3 -o x https://e.invalid/x\n".to_owned(),
            false,
        ),
        (
            "a bare curl in a command substitution",
            "          page=\"$(curl -sS https://e.invalid/x)\"\n".to_owned(),
            false,
        ),
        (
            "two addresses",
            format!("          {index} x https://e.invalid/x https://e.invalid/y\n"),
            false,
        ),
        ("a wget", "          wget -q https://e.invalid/x\n".to_owned(), false),
        (
            "a wget after a `;` with no space",
            "          true;wget -q https://e.invalid/x\n".to_owned(),
            false,
        ),
        (
            "a tool's fetch in the registry's spelling",
            format!("          {index} x https://e.invalid/x{check}"),
            false,
        ),
        (
            "a tool's fetch with a blank line before its checksum",
            format!("          {index} x https://e.invalid/x\n{check}"),
            false,
        ),
        (
            "a fetch whose retry stands on a continued line",
            "          curl -fsS \\\n            --retry 3 --max-time 60 -o x https://e.invalid/x\n"
                .to_owned(),
            true,
        ),
        (
            "a listed spelling after `if`, ended by `; then`",
            format!("          if {index} x https://e.invalid/x; then\n"),
            true,
        ),
        (
            "a listed spelling in a command substitution",
            "          page=\"$(curl -sS --retry 3 --max-time 60 -o /dev/null -w '%{http_code}' -H \"Authorization: Bearer ${GH_TOKEN}\" -H 'Accept: application/vnd.github+json' \"${U}/x\")\"\n"
                .to_owned(),
            true,
        ),
        (
            "a tool's fetch in the one spelling",
            format!("          {TOOL_FETCH}\"$T/x\" \"https://e.invalid/${{V}}/x\"{check}"),
            true,
        ),
        (
            "the word in another word",
            "          echo libcurl curl.se\n".to_owned(),
            true,
        ),
        (
            "an address whose last part is the word",
            format!("          {index} x https://e.invalid/curl\n"),
            true,
        ),
        (
            "a listed spelling after `&&`",
            format!("          true && {index} x https://e.invalid/x\n"),
            true,
        ),
    ];
    for (what, text, holds) in cases {
        let found = refusals("plant.yml", &text);
        assert_eq!(found.is_empty(), holds, "{what}: {found:?}");
    }
}

#[test]
fn a_fetch_tool_called_by_its_path_or_through_another_word_is_refused_1183() {
    let index = "curl -fsS --retry 3 --max-time 60 -o";
    // Each way to call a fetch tool other than its bare word first in its command, around a
    // listed spelling the bare word passes (`@` stands for the tool's name).
    let called: [(&str, &str); 11] = [
        ("by its path", "/usr/bin/@"),
        ("by a relative path", "./bin/@"),
        ("by a quoted path in a variable", "\"$RUNNER_TEMP/bin/@\""),
        ("through `command`", "command @"),
        ("through `env`", "env @"),
        ("through `exec`", "exec @"),
        ("through `xargs`", "echo x | xargs @"),
        ("through `sudo`", "sudo @"),
        ("escaped by a backslash", "\\@"),
        ("inside `bash -c`", "bash -c \"@"),
        ("after an assignment", "A=1 @"),
    ];
    for (how, head) in called {
        for p in ["curl", "wget"] {
            let line = format!(
                "          {}{} x https://e.invalid/x\n",
                head.replace('@', p),
                &index[4..]
            );
            let found = refusals("plant.yml", &line);
            let named = if p == "curl" {
                ["called by its path", "through another word"]
            } else {
                ["a `wget`", "a `wget`"]
            };
            assert!(
                found.iter().any(|r| named.iter().any(|n| r.contains(n))),
                "{p} {how}: {found:?}"
            );
        }
    }
}

//! The ratchet step of `ci.yml`'s `lint` job measures a change against the commit it stands on
//! (#1676, `docs/RATCHETS.md`). No file holds a counted number, so the `--base` line carries
//! every counter's rule: a step that measured against another commit, or ran with no base on a
//! pull request or a group, would let a counter rise unseen.
//!
//! What this file holds, by text (no network, no environment):
//!
//! - **The base of each event.** A pull request: the first parent of the merge commit the job
//!   checks out (`HEAD^1`), refused when `HEAD^2` is not the pull request's head; the event's
//!   `pull_request.base.sha` is never read, being older than that parent once the base branch
//!   moved after the event. A group of the merge queue: the commit the queue built the entry on,
//!   the event's `merge_group.base_sha`, refused when the queue's ref does not end with it or it
//!   is no ancestor of the checkout; never `HEAD^1`, since the queue rebases and the first parent
//!   of an entry of two commits is its own first commit. A push: the previous tip.
//! - **The judged run.** `tools/ratchet/run --check --base "$base"` once, with no base only where
//!   the event has none, and the step's last lines exactly the pinned text, so nothing after
//!   them masks the tool's exit; no `continue-on-error` on the step.
//! - **Nothing before them ends the step.** The step's lines down to `run: |` are the pinned
//!   head, so its `if:` and its environment are the ones read here. Between `run: |` and the
//!   pinned lines the block holds comments, the pinned trap and the tools' own plain cargo runs
//!   alone, so no line ends the step, skips the check or rewrites what the pinned lines read.
//!
//! The bound: the pinned text is read, not run. What a shell or the runner does with it is the
//! planted runs of the pull request that made it (a base that fell after the event, an entry
//! that rises over the one ahead of it), each through the step's own lines.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::PathBuf;

/// The step's environment lines that name the events' fields it reads.
const EVENT_LINES: [&str; 4] = [
    "          PR_HEAD: ${{ github.event.pull_request.head.sha }}\n",
    "          GROUP_BASE: ${{ github.event.merge_group.base_sha }}\n",
    "          GROUP_REF: ${{ github.event.merge_group.head_ref }}\n",
    "          PUSHED_OVER: ${{ github.event.before }}\n",
];

/// The step's first lines, down to the opening of its script: its condition and environment.
const HEAD_LINES: &str = r#"      - name: ratchet
        id: ratchet
        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}
        env:
          RUSTFLAGS: ""
          CARGO_TARGET_DIR: ${{ runner.temp }}/bsv-rs-ratchet-target
          TMPDIR: ${{ runner.temp }}
          PR_HEAD: ${{ github.event.pull_request.head.sha }}
          GROUP_BASE: ${{ github.event.merge_group.base_sha }}
          GROUP_REF: ${{ github.event.merge_group.head_ref }}
          PUSHED_OVER: ${{ github.event.before }}
"#;

/// The line that opens the step's script.
const RUN_LINE: &str = "        run: |\n";

/// The script's first line: it prints the step's verdict and leaves its exit as it was.
const TRAP_LINE: &str =
    r#"trap 'if [ $? -eq 0 ]; then echo "PASS ratchet"; else echo "FAIL ratchet"; fi' EXIT"#;

/// The step's last lines: the base chosen for each event, and the one judged run.
const BASE_LINES: &str = r#"          base="$PUSHED_OVER"
          case "$GITHUB_EVENT_NAME" in
            pull_request)
              if [ "$(git rev-parse --verify --quiet 'HEAD^2')" != "$PR_HEAD" ]; then
                echo "ratchet: the checkout is not the merge of the pull request's head $PR_HEAD" >&2
                exit 1
              fi
              base="$(git rev-parse 'HEAD^1')"
              ;;
            merge_group)
              if [ "${GROUP_REF##*-}" != "$GROUP_BASE" ] || ! git merge-base --is-ancestor "$GROUP_BASE" HEAD; then
                echo "ratchet: the group's base '$GROUP_BASE' is not the commit its entry stands on" >&2
                exit 1
              fi
              base="$GROUP_BASE"
              ;;
          esac
          if [ -n "$base" ] && [ "$base" != 0000000000000000000000000000000000000000 ]; then
            if ! git rev-parse --verify --quiet --end-of-options "${base}^{commit}" >/dev/null 2>&1; then
              git fetch --quiet --no-tags origin "$base"
            fi
            tools/ratchet/run --check --base "$base" --summary "$GITHUB_STEP_SUMMARY"
          else
            tools/ratchet/run --check --summary "$GITHUB_STEP_SUMMARY"
          fi
"#;

fn read(path: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    fs::read_to_string(root.join(path))
        .unwrap_or_else(|e| panic!("read {path}: {e}"))
        .replace("\r\n", "\n")
}

/// The ratchet step's text: from its `- name:` line to the next step's, the blank line between
/// them left out.
fn ratchet_step(ci: &str) -> Option<&str> {
    let start = ci.find("      - name: ratchet\n")?;
    let rest = &ci[start..];
    let end = rest[1..].find("\n      - ").map_or(rest.len(), |at| at + 2);
    Some(rest[..end].trim_end_matches('\n'))
}

/// What the step lacks or holds against the rules above, each named.
fn refusals(ci: &str) -> Vec<String> {
    let Some(step) = ratchet_step(ci) else {
        return vec!["lint: no ratchet step".into()];
    };
    let mut out = Vec::new();
    if !step.contains("        id: ratchet\n") {
        out.push("ratchet: the step is not `id: ratchet`".into());
    }
    for line in EVENT_LINES {
        if !step.contains(line) {
            out.push(format!("ratchet: the step does not read {}", line.trim()));
        }
    }
    // the comments aside: they say why the event's other fields are not read
    let code: String = step
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    for field in [
        "pull_request.base",
        "github.base_ref",
        "HEAD~",
        "continue-on-error",
        "|| true",
    ] {
        if code.contains(field) {
            out.push(format!("ratchet: the step names `{field}`"));
        }
    }
    if !format!("{step}\n").ends_with(BASE_LINES) {
        out.push("ratchet: the step's last lines are not the pinned base and run".into());
    }
    out.extend(lines_before_the_pinned(step));
    if step.matches("tools/ratchet/run --check").count() != 2 {
        out.push(
            "ratchet: the step runs the check other than once with a base, once without".into(),
        );
    }
    out
}

/// What stands before the pinned base and run against the rule: a head other than the pinned
/// one, and each line of the script there that is no comment, not the pinned trap and no plain
/// cargo run (one command, with nothing joined to it that could end the step or pass a failure).
fn lines_before_the_pinned(step: &str) -> Vec<String> {
    let Some((head, block)) = step.split_once(RUN_LINE) else {
        return vec!["ratchet: the step has no `run: |` block".into()];
    };
    let mut out = Vec::new();
    if head != HEAD_LINES {
        out.push("ratchet: the step's lines before its script are not the pinned head".into());
    }
    // a block that does not end with the pinned lines is refused by its own name above
    let before = block
        .strip_suffix(BASE_LINES.trim_end_matches('\n'))
        .unwrap_or("");
    for line in before.lines().map(str::trim_start) {
        let plain_cargo = line.starts_with("cargo ")
            && !line.contains([';', '&', '|', '`', '$', '<', '>', '(', '\\']);
        if !(line.starts_with('#') || line == TRAP_LINE || plain_cargo) {
            out.push(format!(
                "ratchet: a line before the pinned base and run: `{line}`"
            ));
        }
    }
    out
}

fn planted(ci: &str, from: &str, to: &str) -> String {
    assert!(
        ci.contains(from),
        "the plant's text is not in ci.yml: {from}"
    );
    ci.replacen(from, to, 1)
}

#[test]
fn the_ratchet_step_measures_each_event_against_the_commit_it_stands_on_1676() {
    let ci = read(".github/workflows/ci.yml");
    assert_eq!(refusals(&ci), Vec::<String>::new());
}

#[test]
fn each_planted_fault_of_the_ratchet_step_is_refused_1676() {
    let ci = read(".github/workflows/ci.yml");
    let not_pinned = "ratchet: the step's last lines are not the pinned base and run";
    for (fault, from, to, refusal) in [
        (
            "the judged run without its base",
            r#"run --check --base "$base" --summary"#,
            "run --check --summary",
            not_pinned,
        ),
        (
            "a pull request whose checkout is no merge passes",
            "the pull request's head $PR_HEAD\" >&2\n                exit 1",
            "the pull request's head $PR_HEAD\" >&2\n                true",
            not_pinned,
        ),
        (
            "a group whose base is unreadable passes",
            "stands on\" >&2\n                exit 1",
            "stands on\" >&2\n                true",
            not_pinned,
        ),
        (
            "a pull request measured against the event's base",
            "          PR_HEAD: ${{ github.event.pull_request.head.sha }}\n",
            "          PR_HEAD: ${{ github.event.pull_request.base.sha }}\n",
            "ratchet: the step names `pull_request.base`",
        ),
        (
            "a group measured against its head's first parent",
            "              base=\"$GROUP_BASE\"\n",
            "              base=\"$(git rev-parse 'HEAD^1')\"\n",
            not_pinned,
        ),
        (
            "a line after the run that masks its exit",
            "            tools/ratchet/run --check --summary \"$GITHUB_STEP_SUMMARY\"\n          fi\n",
            "            tools/ratchet/run --check --summary \"$GITHUB_STEP_SUMMARY\"\n          fi\n          exit 0\n",
            not_pinned,
        ),
        (
            "the step's failure passed",
            "        id: ratchet\n",
            "        id: ratchet\n        continue-on-error: true\n",
            "ratchet: the step names `continue-on-error`",
        ),
        (
            "the group's base not read",
            "          GROUP_BASE: ${{ github.event.merge_group.base_sha }}\n          GROUP_REF:",
            "          GROUP_REF:",
            "ratchet: the step does not read GROUP_BASE: ${{ github.event.merge_group.base_sha }}",
        ),
        (
            "the step ended green before the base is chosen",
            "          base=\"$PUSHED_OVER\"\n",
            "          exit 0\n          base=\"$PUSHED_OVER\"\n",
            "ratchet: a line before the pinned base and run: `exit 0`",
        ),
        (
            "the script left by a return before the base is chosen",
            "          base=\"$PUSHED_OVER\"\n",
            "          return 0\n          base=\"$PUSHED_OVER\"\n",
            "ratchet: a line before the pinned base and run: `return 0`",
        ),
        (
            "the event renamed before the base is chosen",
            "          base=\"$PUSHED_OVER\"\n",
            "          GITHUB_EVENT_NAME=push\n          base=\"$PUSHED_OVER\"\n",
            "ratchet: a line before the pinned base and run: `GITHUB_EVENT_NAME=push`",
        ),
        (
            "a tool's failed run passed, and the step ended with it",
            "tools/extract-check/Cargo.toml\n          # no code-health increase",
            "tools/extract-check/Cargo.toml || exit 0\n          # no code-health increase",
            "ratchet: a line before the pinned base and run: `cargo +1.95.0 test --locked --manifest-path tools/extract-check/Cargo.toml || exit 0`",
        ),
        (
            "a tool's failed run passed by a trailing `|| true`",
            "tools/extract-check/Cargo.toml\n          # no code-health increase",
            "tools/extract-check/Cargo.toml || true\n          # no code-health increase",
            "ratchet: a line before the pinned base and run: `cargo +1.95.0 test --locked --manifest-path tools/extract-check/Cargo.toml || true`",
        ),
        (
            "the trap made to end the step green",
            "else echo \"FAIL ratchet\"; fi' EXIT\n",
            "else echo \"FAIL ratchet\"; fi; exit 0' EXIT\n",
            "ratchet: a line before the pinned base and run: `trap 'if [ $? -eq 0 ]; then echo \"PASS ratchet\"; else echo \"FAIL ratchet\"; fi; exit 0' EXIT`",
        ),
        (
            "the step's condition changed, so the check is skipped",
            "        id: ratchet\n        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n",
            "        id: ratchet\n        if: ${{ !cancelled() && steps.ready.outcome == 'success' && github.event_name == 'push' }}\n",
            "ratchet: the step's lines before its script are not the pinned head",
        ),
        (
            "the script run by a shell that does not stop at a failed line",
            "          PUSHED_OVER: ${{ github.event.before }}\n        run: |\n",
            "          PUSHED_OVER: ${{ github.event.before }}\n        shell: bash {0}\n        run: |\n",
            "ratchet: the step's lines before its script are not the pinned head",
        ),
    ] {
        let found = refusals(&planted(&ci, from, to));
        assert!(
            found.iter().any(|line| line == refusal),
            "{fault}: not refused as `{refusal}`: {found:?}"
        );
    }
}

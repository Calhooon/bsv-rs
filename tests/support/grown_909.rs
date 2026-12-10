//! A workflow grown by what a rule allows (#909): the readers of the workflow guards answer,
//! on one thread, a text put in a file's place, so a guard's own tests can be run again on a
//! tree that gained a job, a step or a line.
//!
//! The finding: a guard's test that counted a line's copies in a workflow, replaced the
//! earliest copy of a line wherever it stood, or compared its rule's answer with a list of
//! today's jobs, failed when a workflow gained something the rule itself allows. Each guard
//! this file serves keeps one test named `..._909` that grows the tree's workflows and runs
//! the guard's other tests on them; a new pin of the layout fails there, on the pull request
//! that writes it.
//!
//! Nothing here reads the network or the environment. The texts live in a thread-local, so a
//! test running beside the grown one on another thread reads the tree's files.
#![allow(dead_code)]
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::cell::RefCell;

thread_local! {
    static GROWN: RefCell<Vec<(String, String)>> = const { RefCell::new(Vec::new()) };
}

/// `text`, the tree's reading of the file `path` names, or the text `growing` put in its
/// place on this thread. A file is known by its name alone (`ci.yml`).
pub(crate) fn or_grown(path: &str, text: String) -> String {
    let name = path.rsplit('/').next().unwrap_or(path);
    GROWN
        .with(|grown| {
            grown
                .borrow()
                .iter()
                .find(|(file, _)| file == name)
                .map(|(_, text)| text.clone())
        })
        .unwrap_or(text)
}

/// Puts the tree's files back when it goes, a panic's unwinding included: under one test
/// thread the tests after a failed grown one read the tree again.
struct Regrown;

impl Drop for Regrown {
    fn drop(&mut self) {
        GROWN.with(|grown| grown.borrow_mut().clear());
    }
}

/// Runs `body` with each `(file name, text)` read in the file's place on this thread, then
/// puts the tree's files back, whether `body` returns or panics.
pub(crate) fn growing(files: Vec<(&str, String)>, body: impl FnOnce()) {
    GROWN.with(|grown| {
        let mut grown = grown.borrow_mut();
        assert!(grown.is_empty(), "`growing` inside `growing`");
        grown.extend(files.into_iter().map(|(f, t)| (f.to_owned(), t)));
    });
    let _regrown = Regrown;
    body();
}

/// Runs every test of `tests` (each a guard's own `#[test]`, by its name) and fails naming
/// each one that failed, so one run shows every test the grown tree breaks; a failed test's
/// own message is printed above by the panic hook.
pub(crate) fn holding(tests: &[(&str, fn())]) {
    let failed: Vec<&str> = tests
        .iter()
        .filter(|(_, test)| std::panic::catch_unwind(test).is_err())
        .map(|(name, _)| *name)
        .collect();
    assert!(
        failed.is_empty(),
        "{} of {} tests fail on the grown workflows: {failed:?}",
        failed.len(),
        tests.len()
    );
}

/// Where the job `job` stands in `text`: from its key at two spaces to the next key at two
/// spaces or at none (the comment lines above the next job are the next job's).
pub(crate) fn job_span(text: &str, job: &str) -> (usize, usize) {
    let at = text
        .find(&format!("\n  {job}:\n"))
        .unwrap_or_else(|| panic!("no job `{job}`"))
        + 1;
    let mut end = text.len();
    let mut line_start = at + job.len() + 4;
    let mut comment: Option<usize> = None;
    while line_start < text.len() {
        let line_end = text[line_start..]
            .find('\n')
            .map_or(text.len(), |i| line_start + i + 1);
        let line = &text[line_start..line_end];
        if line.starts_with("  #") {
            comment.get_or_insert(line_start);
        } else if line.trim().is_empty() || line.starts_with("   ") {
            if !line.trim().is_empty() {
                comment = None;
            }
        } else {
            end = comment.unwrap_or(line_start);
            break;
        }
        line_start = line_end;
    }
    (at, end)
}

/// The job's own text, from its key's line.
pub(crate) fn job_text<'a>(text: &'a str, job: &str) -> &'a str {
    let (at, end) = job_span(text, job);
    &text[at..end]
}

/// `text` with `edit` applied to the job `job` alone.
pub(crate) fn in_job_by(text: &str, job: &str, edit: impl FnOnce(&str) -> String) -> String {
    let (at, end) = job_span(text, job);
    format!("{}{}{}", &text[..at], edit(&text[at..end]), &text[end..])
}

/// The names of the job's `needs:` (a name or a flow list at four spaces); none when the job
/// has no such line.
pub(crate) fn needs_in(text: &str, job: &str) -> Vec<String> {
    job_text(text, job)
        .lines()
        .find_map(|line| line.strip_prefix("    needs:"))
        .unwrap_or("")
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `text` with the job's `needs:` line written as the flow list `needs` (the line removed
/// when the list is empty). The job must carry a `needs:` line.
pub(crate) fn with_needs(text: &str, job: &str, needs: &[String]) -> String {
    in_job_by(text, job, |body| {
        let line = body
            .lines()
            .find(|line| line.starts_with("    needs:"))
            .unwrap_or_else(|| panic!("`{job}` has no `needs:` line"));
        let new = if needs.is_empty() {
            String::new()
        } else {
            format!("    needs: [{}]\n", needs.join(", "))
        };
        body.replacen(&format!("{line}\n"), &new, 1)
    })
}

/// `text` with `need` taken out of the job's `needs:`, whatever else the list holds.
pub(crate) fn without_need(text: &str, job: &str, need: &str) -> String {
    let had = needs_in(text, job);
    assert!(
        had.iter().any(|n| n == need),
        "`{job}` does not need `{need}`: {had:?}"
    );
    let kept: Vec<String> = had.into_iter().filter(|n| n != need).collect();
    with_needs(text, job, &kept)
}

/// `text` with `need` added to the job's `needs:`.
pub(crate) fn with_need(text: &str, job: &str, need: &str) -> String {
    let mut needs = needs_in(text, job);
    needs.push(need.to_owned());
    with_needs(text, job, &needs)
}

/// `text` with the job text `job` (from its key's line to a closing blank line) put ahead of
/// every job under `jobs:`.
pub(crate) fn with_job_ahead(text: &str, job: &str) -> String {
    let at = text.find("\njobs:\n").expect("`jobs:`") + "\njobs:\n".len();
    format!("{}{job}{}", &text[..at], &text[at..])
}

/// `text` with a copy of the job `job` under the key `copy` put after it, `edit` applied to
/// the copy.
pub(crate) fn with_copy_after(
    text: &str,
    job: &str,
    copy: &str,
    edit: impl FnOnce(&str) -> String,
) -> String {
    let (at, end) = job_span(text, job);
    let body = text[at..end].replacen(&format!("  {job}:\n"), &format!("  {copy}:\n"), 1);
    let mut body = edit(&body);
    if !body.ends_with("\n\n") {
        body.push('\n');
    }
    let gap = if text[at..end].ends_with("\n\n") {
        ""
    } else {
        "\n"
    };
    format!("{}{gap}{body}{}", &text[..end], &text[end..])
}

/// A light job of two cells that reads the plan's window figure and repeats, ahead of every
/// other job, lines the heavy jobs carry: no mutants, no fuzzing, no dispatch, no wait.
pub(crate) const LIGHT_JOB: &str = "  note-909:
    name: A light job the rules allow (#909)
    needs: source
    runs-on: ubuntu-latest
    timeout-minutes: 5
    strategy:
      fail-fast: false
      max-parallel: ${{ fromJSON(needs.source.outputs.max_parallel) }}
      matrix:
        note: [one, two]
    steps:
      - name: A step the rules allow
        run: |
          set -euo pipefail
          before=\"$(date)\"
          echo \"a line the rules allow: ${{ matrix.note }} $before\"

";

/// The nightly grown by what its rules allow: [`LIGHT_JOB`] ahead of every job, and a second
/// weekly dispatch `bench-909`, a copy of `bench` (its wait, its figures, its `if:`) that
/// runs after `bench` and ahead of `ci-full-main`.
pub(crate) fn nightly_grown(nightly: &str) -> String {
    let mut needs = needs_in(nightly, "bench");
    needs.push("bench".to_owned());
    let grown = with_copy_after(nightly, "bench", "bench-909", |copy| {
        with_needs(&format!("\n{copy}"), "bench-909", &needs)[1..].to_owned()
    });
    let grown = with_need(&grown, "ci-full-main", "bench-909");
    with_job_ahead(&grown, LIGHT_JOB)
}

/// `text` with `from` replaced by `to` once inside the job `job` alone; the job must hold it.
pub(crate) fn in_job(text: &str, job: &str, from: &str, to: &str) -> String {
    in_job_by(text, job, |body| {
        assert!(body.contains(from), "`{from}` is not in the job `{job}`");
        body.replacen(from, to, 1)
    })
}

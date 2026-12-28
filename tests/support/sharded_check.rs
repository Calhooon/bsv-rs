//! A text reader of two named jobs of `ci.yml`, not a YAML parser: it holds that the shards'
//! job runs on the pinned events with exactly the pinned strategy and that the gate is the pinned
//! job byte for byte (waiting for the shards, red on any result of theirs but `success`), each
//! block it reads running to the next line of content no deeper than the block's key, blank
//! lines and comments inside it skipped. It reads no other job and no key of the shards' job but
//! `strategy:` and `if:`, and a form of those it does not know (a flow mapping, an anchor) is
//! refused, not followed. Its [`job`] and [`job_steps`] are read by
//! `tests/arch_ci_runs_every_test.rs` (the Test Suite's parts and their plan step), its
//! [`job_head`] by every guard of a job cut in parts, which holds the job's own keys wherever they
//! sit in it, and its [`run_steps`] and [`every_gate_passed`] by the guards that hold each command
//! to a pinned text.
//! Not held: the workflow's top-level `env:` and `defaults:`, and the steps that are actions
//! (`uses:`) with their inputs.
#![allow(dead_code)] // Each test reads the part its check needs.

/// A required context fed by three shards: the shards' job, the gate's job, the context the
/// gate reports and the words its error names the run by.
pub(crate) struct ShardedCheck {
    /// The id of the matrix job, one cell a shard.
    pub(crate) shards: &'static str,
    /// The id of the job that reports the one context.
    pub(crate) gate: &'static str,
    /// The context the gate reports, a required check of `main`.
    pub(crate) context: &'static str,
    /// The run as the gate's error names it (`a shard of the <run> did not pass`).
    pub(crate) run: &'static str,
}

/// The events both jobs run on: a pull request, a group of the merge queue, a push to main and
/// the scheduled run on main.
pub(crate) const EVENTS: &str = "github.event_name == 'pull_request' || github.event_name == 'merge_group' || ((github.event_name == 'push' || github.event_name == 'schedule') && github.ref == 'refs/heads/main')";

/// The shards' strategy, its comments aside: every key and value, so a key that drops or adds a
/// cell, a list a run computes, a cap of none or a run cut short by one red cell is refused.
pub(crate) const STRATEGY: &str =
    "      fail-fast: false\n      max-parallel: 3\n      matrix:\n        shard: [1, 2, 3]\n";

/// A line's indentation, in spaces.
fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// A line that is neither blank (spaces alone included) nor a comment: the only lines that end
/// a block.
fn is_content(line: &str) -> bool {
    let text = line.trim_start();
    !text.is_empty() && !text.starts_with('#')
}

/// A job of the workflow: from its key at two spaces to its last line of content, the block
/// ending before the next line of content at two spaces or fewer (the next job, or a key of the
/// file); a blank line or a comment, at any indentation, never ends it, and those after its last
/// line of content are left out.
pub(crate) fn job<'a>(ci: &'a str, id: &str) -> Option<&'a str> {
    let start = ci.find(&format!("\n  {id}:\n"))? + 1;
    let rest = &ci[start..];
    let mut end = rest.find('\n').unwrap_or(rest.len());
    let mut at = 0;
    for line in rest.split_inclusive('\n') {
        let text = line.trim_end_matches('\n');
        if at > 0 && is_content(text) {
            if indent(text) <= 2 {
                break;
            }
            end = at + text.len();
        }
        at += line.len();
    }
    Some(&rest[..end])
}

/// The job's entries under `key:` at four spaces, each its lines of content: the key's line and
/// every line of content below it until the next at four spaces or fewer (so a value continued
/// on a deeper line belongs to it); blank lines and comments are skipped and never end it.
fn job_entries<'a>(job: &'a str, key: &str) -> Vec<Vec<&'a str>> {
    let open = format!("    {key}:");
    let mut lines = job.lines().filter(|l| is_content(l)).peekable();
    let mut entries = Vec::new();
    while let Some(line) = lines.next() {
        if line.starts_with(&open) {
            let mut entry = vec![line];
            while let Some(more) = lines.next_if(|l| indent(l) > 4) {
                entry.push(more);
            }
            entries.push(entry);
        }
    }
    entries
}

/// The job's `strategy:` block, its lines of content to the block's end; `None` when the job
/// has no block key or more than one.
fn strategy(job: &str) -> Option<String> {
    let [entry] = &job_entries(job, "strategy")[..] else {
        return None;
    };
    let (head, body) = entry.split_first()?;
    (*head == "    strategy:").then(|| body.iter().flat_map(|l| [*l, "\n"]).collect())
}

/// The gate's job as it must stand, whole.
pub(crate) fn gate_job(check: &ShardedCheck) -> String {
    let ShardedCheck {
        shards,
        gate,
        context,
        run,
    } = check;
    format!(
        "  {gate}:
    name: {context}
    needs: [{shards}]
    if: always() && ({EVENTS})
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions: {{}}
    steps:
      - name: Every shard passed
        env:
          SHARDS: ${{{{ needs.{shards}.result }}}}
        run: |
          echo \"the three shards: $SHARDS\"
          if [ \"$SHARDS\" != success ]; then
            echo \"::error::a shard of the {run} did not pass: $SHARDS\"
            exit 1
          fi"
    )
}

/// The refusals of a sharded required check: the shards' job missing, its strategy other than
/// [`STRATEGY`], its `if:` other than [`EVENTS`] or written twice, and the gate other than
/// [`gate_job`] byte for byte.
pub(crate) fn sharded_check_refusals(ci: &str, check: &ShardedCheck) -> Vec<String> {
    let shards = check.shards;
    let Some(cells) = job(ci, shards) else {
        return vec![format!("ci.yml has no job `{shards}`")];
    };
    let mut errors = Vec::new();
    if strategy(cells).as_deref() != Some(STRATEGY) {
        errors.push(format!(
            "the strategy of `{shards}` is not the three shards written out, fail-fast off"
        ));
    }
    if job_entries(cells, "if") != [vec![format!("    if: {EVENTS}").as_str()]] {
        errors.push(format!(
            "the job `{shards}` runs on other than the pinned events"
        ));
    }
    if job(ci, check.gate) != Some(gate_job(check).as_str()) {
        errors.push(format!(
            "the job `{}` is not the pinned gate of `{shards}`",
            check.gate
        ));
    }
    errors
}

/// The faults that would let a shard go unrun, or unread, while the one context stays green,
/// each planted in `ci` as `(what, the planted text, the refusal it must draw)`: each test of a
/// sharded check asserts its whole refusals of each planted text are that one refusal.
pub(crate) fn planted_faults(
    ci: &str,
    check: &ShardedCheck,
) -> Vec<(&'static str, String, String)> {
    let shards = job(ci, check.shards).expect("the shards' job");
    let gate = job(ci, check.gate).expect("the gate's job");
    let in_job = |job: &str, from: &str, to: &str| {
        assert_eq!(job.matches(from).count(), 1, "{from}");
        assert_eq!(ci.matches(job).count(), 1, "the job once");
        ci.replacen(job, &job.replacen(from, to, 1), 1)
    };
    let list = "\n        shard: [1, 2, 3]\n";
    let events = format!("\n    if: {EVENTS}\n");
    let strategy = format!(
        "the strategy of `{}` is not the three shards written out, fail-fast off",
        check.shards
    );
    let events_error = format!(
        "the job `{}` runs on other than the pinned events",
        check.shards
    );
    let gate_error = format!(
        "the job `{}` is not the pinned gate of `{}`",
        check.gate, check.shards
    );
    let mut faults = Vec::new();
    for (what, to) in [
        ("an exclude of one shard", "\n        shard: [1, 2, 3]\n        exclude:\n          - shard: 2\n"),
        ("an include that overrides a cell", "\n        shard: [1, 2, 3]\n        include:\n          - shard: 2\n            skip: true\n"),
        ("the list replaced by an expression", "\n        shard: ${{ fromJSON(needs.plan.outputs.shards) }}\n"),
        ("a shard dropped", "\n        shard: [1, 2]\n"),
        ("a shard run twice", "\n        shard: [1, 2, 3, 3]\n"),
        ("the list written twice", "\n        shard: [1, 2, 3]\n        shard: [1]\n"),
        ("the matrix gone", "\n"),
        ("an exclude after a blank line", "\n        shard: [1, 2, 3]\n\n        exclude:\n          - shard: 2\n"),
        ("an include after a comment line", "\n        shard: [1, 2, 3]\n  # the cells\n        include:\n          - shard: 2\n            skip: true\n"),
    ] {
        faults.push((what, in_job(shards, list, to), strategy.clone()));
    }
    for (what, from, to) in [
        (
            "no cap",
            "      max-parallel: 3\n",
            "      max-parallel: 0\n",
        ),
        (
            "fail-fast on",
            "      fail-fast: false\n",
            "      fail-fast: true\n",
        ),
        (
            "the strategy gone",
            "\n    strategy:\n",
            "\n    strategy-gone:\n",
        ),
    ] {
        faults.push((what, in_job(shards, from, to), strategy.clone()));
    }
    for (what, to) in [
        (
            "a job-level if: that skips the cells",
            format!("\n    if: ({EVENTS}) && github.run_attempt == 1\n"),
        ),
        ("a second job-level if:", format!("{events}    if: false\n")),
        (
            "a job-level if: continued on the next line",
            format!("{events}      && github.run_attempt == 1\n"),
        ),
    ] {
        faults.push((what, in_job(shards, &events, &to), events_error.clone()));
    }
    for (what, from, to) in [
        (
            "a gate that names another job in needs",
            format!("    needs: [{}]\n", check.shards),
            "    needs: [lint]\n".to_owned(),
        ),
        (
            "a gate that passes on a red shard",
            "            exit 1\n".to_owned(),
            "            exit 0\n".to_owned(),
        ),
        (
            "a gate that reads only a failure",
            "if [ \"$SHARDS\" != success ]; then".to_owned(),
            "if [ \"$SHARDS\" = failure ]; then".to_owned(),
        ),
        (
            "a gate skipped when a shard is",
            "    if: always() && (".to_owned(),
            "    if: success() && (".to_owned(),
        ),
        (
            "a gate that reads another job's result",
            format!("needs.{}.result", check.shards),
            "needs.lint.result".to_owned(),
        ),
        (
            "a gate step skipped after a line of spaces",
            "            exit 1\n          fi".to_owned(),
            "            exit 1\n          fi\n  \n        if: false".to_owned(),
        ),
        (
            "a gate step skipped after a comment line",
            "            exit 1\n          fi".to_owned(),
            "            exit 1\n          fi\n  # the step's own verdict\n        if: false"
                .to_owned(),
        ),
        (
            "a gate under another name",
            format!("    name: {}\n", check.context),
            format!("    name: {}s\n", check.context),
        ),
    ] {
        faults.push((what, in_job(gate, &from, &to), gate_error.clone()));
    }
    faults
}

/// A job in two: the lines of its own keys, and its steps. The steps end where a list under
/// `steps:` ends, before the next line of content at four spaces or fewer: a key written after
/// the last step is the job's own, as one above `steps:` is.
fn keys_and_steps(job: &str) -> (String, &str) {
    let open = "\n    steps:\n";
    let Some(at) = job.find(open) else {
        return (job.to_owned(), "");
    };
    let (above, below) = (&job[..=at], &job[at + open.len()..]);
    let steps: usize = below
        .split_inclusive('\n')
        .take_while(|line| !is_content(line) || indent(line) > 4)
        .map(str::len)
        .sum();
    let first = at + open.len() - 1; // the line end the first step's `- ` follows
    (
        format!("{above}{}", &below[steps..]),
        &job[first..=first + steps],
    )
}

/// The steps of a job, each from its `-` at six spaces to the next, less the comments and
/// blank lines that close it (they open the step after it).
pub(crate) fn job_steps(job: &str) -> Vec<String> {
    let (_, steps) = keys_and_steps(job);
    steps
        .split("\n      -")
        .skip(1)
        .map(|chunk| {
            let mut lines: Vec<&str> = chunk.lines().collect();
            while lines
                .last()
                .is_some_and(|l| l.trim().is_empty() || l.trim_start().starts_with('#'))
            {
                lines.pop();
            }
            format!("      -{}\n", lines.join("\n"))
        })
        .collect()
}

/// `text` without its comment lines and blank lines. Such a line stays where bash or the runner
/// would read more in it: after a line that `\` continues, which it cuts short, and with an
/// expression in it, which the runner writes out before bash reads the line.
fn uncommented(text: &str) -> String {
    let mut kept = String::new();
    for line in text.lines() {
        if is_content(line) || kept.ends_with("\\\n") || line.contains("${{") {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    kept
}

/// A job's own keys, all but its steps (its name, runner, rights, environment, matrix, and any
/// condition, shell or absorbed failure), its comment lines left out: the ones above `steps:`,
/// then any after the last step.
pub(crate) fn job_head(job: &str) -> String {
    uncommented(&keys_and_steps(job).0)
}

/// `ci` with a key of the job `id` written after its last step, each key that skips the job's
/// work or lets its failure through in turn, behind a step that is an action; and one behind
/// the last step itself. Each is `(what, the planted text)`.
pub(crate) fn planted_after_the_steps(ci: &str, id: &str) -> Vec<(String, String)> {
    let text = job(ci, id).expect("the job");
    assert_eq!(ci.matches(text).count(), 1, "the job once");
    let action = "      - uses: actions/github-script@v7\n        if: false\n";
    let shell = "    defaults: { run: { shell: 'true {0}' } }";
    [
        (action, shell),
        (action, "    continue-on-error: true"),
        (action, "    env: { RUSTFLAGS: --cap-lints=allow }"),
        (action, "    if: false"),
        ("", shell),
    ]
    .into_iter()
    .map(|(step, key)| {
        let planted = format!("{text}\n{step}{key}");
        let what = format!("`{id}` ends with {step:?} and{key}");
        (what, ci.replacen(text, &planted, 1))
    })
    .collect()
}

/// The steps of a job that run a command of their own (`run:`, no action), in order, their
/// comment lines left out: a check that holds them to a pinned list holds every command, its
/// condition and its environment, with no reading of the shell.
pub(crate) fn run_steps(job: &str) -> Vec<String> {
    job_steps(job)
        .iter()
        .filter(|step| !step.contains("\n        uses: ") && !step.starts_with("      - uses: "))
        .map(|step| uncommented(step))
        .collect()
}

/// The last step of a job of several gates, as [`run_steps`] reads it: it fails the job `word`
/// unless the outcome of each of `gates` (a step's id and the gate's name) is `success`, or
/// `skipped` on a change of documents alone; the gate `always` runs on such a change too.
pub(crate) fn every_gate_passed(
    word: &str,
    gates: &[(&str, &str)],
    always: Option<&str>,
) -> String {
    let rows: String = gates
        .iter()
        .map(|(id, gate)| format!("            ${{{{ steps.{id}.outcome }}}} {gate}\n"))
        .collect();
    let but = always.map_or(String::new(), |gate| format!(" && [ \"$gate\" != {gate} ]"));
    EVERY_GATE_PASSED
        .replace("<rows>\n", &rows)
        .replace("<but>", &but)
        .replace("<word>", word)
}

const EVERY_GATE_PASSED: &str = r#"      - name: Every gate passed
        if: ${{ !cancelled() }}
        env:
          DOCS_ONLY: ${{ steps.plan.outputs.docs_only }}
          VERDICTS: |
<rows>
        run: |
          failed=()
          pos=0
          while IFS= read -r line; do
            pos=$((pos + 1))
            outcome=${line%% *}
            gate=
            case "$line" in *" "*) gate=${line#* } ;; esac
            if [ -z "$gate" ]; then
              echo "FAIL gate $pos (no gate name; outcome '${outcome}')"
              failed+=("gate $pos (no name)")
            elif [ "$outcome" = success ]; then
              echo "PASS $gate"
            elif [ "$outcome" = skipped ] && [ "$DOCS_ONLY" = true ]<but>; then
              echo "SKIP $gate (docs-only: nothing to build, #668)"
            else
              echo "FAIL $gate (gate $pos: ${outcome:-not run})"
              failed+=("$gate")
            fi
          done <<< "${VERDICTS%$'\n'}"
          if [ "${#failed[@]}" -ne 0 ]; then
            echo "::error::<word>: ${#failed[@]} gate(s) failed: $(printf '%s, ' "${failed[@]}" | sed 's/, $//')"
            exit 1
          fi
"#;

/// `ci` with `from`, which stands once in the job `id`, written as `to`.
pub(crate) fn planted(ci: &str, id: &str, from: &str, to: &str) -> String {
    let text = format!("{}\n", job(ci, id).expect("the job"));
    assert_eq!(
        text.matches(from).count(),
        1,
        "{from:?}: planted in one place"
    );
    assert_eq!(ci.matches(&text).count(), 1, "the job once");
    ci.replacen(&text, &text.replace(from, to), 1)
}

#!/usr/bin/env python3
"""Every feature set a step builds, each red one named, the step failed at its end (#1183).

A loop of `cargo check` under `set -e` stops at its first red set, and `cargo hack` without
`--keep-going` does the same, so a second and a third break stay hidden until the first is
mended and a run spent. `features.yml`'s `features` job runs each command through `run`,
which streams the command's output, records its verdict and exits 0 whatever the verdict was,
and ends each step with `verdict`, which writes one line a red set to the step's summary, the
first error line of each, and exits 1 when any set was red.

`cargo hack --keep-going` runs many sets in one command: its output is read a set at a time,
each set opening at the tool's own `running `<command>`` line, and a set is red when the tool
reports the failure of its process (`error: process didn't exit successfully`) inside it. The
tool's own count of failures (`failed to run <n> commands`) must equal the sets found red, and
a command that exits non-zero with no red set found is named red whole: a reading that falls
short never reads green.

`slices` prints the feature slices of `ci.yml`'s Clippy step, its loop's words one a line, as
`tests/arch_feature_gated_targets.rs` reads them: the one list of the slices whose tests
`ci.yml`'s job `tests-feature-sets` builds on every pull request (#1772), so that job keeps no
second list. A workflow with no such step or loop prints nothing and exits 1.

Usage:
    feature_sets.py run --record <file> -- <command> [<argument> ...]
    feature_sets.py verdict --record <file> [--summary <file>]
    feature_sets.py slices <workflow>

Read by `.github/workflows/features.yml` and `ci.yml`'s Clippy step and its job
`tests-feature-sets`; held by `test_feature_sets.py` and `tests/arch_feature_gated_targets.rs`.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

# The modules beside this file are found in its own folder, also under `python3 -I`.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cli_paths  # noqa: E402

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
ERROR = re.compile(r"^error(\[E\d+\])?:")
# `cargo hack`'s line before each command it runs: `info: running `<command>` on <package>
# (<k>/<n>)`, or `::group::running ...` in a GitHub Actions log
RUNNING = re.compile(r"^(?:info: |::group::)running `([^`]+)`")
PROCESS_FAILED = "process didn't exit successfully"
HACK_FAILED = re.compile(r"failed to run (\d+) commands")


def first_error(lines):
    """The first line of `lines` that is a compiler's or cargo's error, or None."""
    return next((line for line in lines if ERROR.match(line)), None)


def judge(command, status, lines):
    """The sets one command ran, each `{"set", "red", "error"}`.

    `lines` is the command's output without colour. A command with no `running` line is one
    set, red when its status is not 0. A command of `cargo hack` is a set a `running` line:
    red when the tool reports its process failed inside it; and when the sets so read do not
    account for the status or the tool's own count of failures, the command is named red whole.
    """
    sets, current = [], None
    for line in lines:
        opened = RUNNING.match(line)
        if opened:
            current = {"set": opened.group(1), "red": False, "lines": []}
            sets.append(current)
        elif current is not None:
            current["lines"].append(line)
            if PROCESS_FAILED in line:
                current["red"] = True
    whole = " ".join(command)
    if not sets:
        return [{"set": whole, "red": status != 0,
                 "error": first_error(lines) if status != 0 else None}]
    out = [{"set": s["set"], "red": s["red"], "error": first_error(s["lines"]) if s["red"] else None}
           for s in sets]
    counted = [int(m.group(1)) for m in map(HACK_FAILED.search, lines) if m]
    red = sum(s["red"] for s in out)
    if (status != 0 and red == 0) or (status == 0 and red) or (counted and counted[-1] != red):
        out.append({"set": whole, "red": True,
                    "error": f"exit status {status}, {red} sets read red, the tool counted "
                             f"{counted[-1] if counted else 'none'}: {first_error(lines)}"})
    return out


def run_command(args):
    """Run one command, stream its output, append its sets to the record; exit 0."""
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        print("feature_sets.py run: no command", file=sys.stderr)
        return 2
    lines = []
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, errors="replace")
    except OSError as error:
        status, lines = 127, [f"error: {error}"]
        print(lines[0], flush=True)
    else:
        assert process.stdout is not None
        for line in process.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            lines.append(ANSI.sub("", line.rstrip("\n")))
        status = process.wait()
    with open(args.record, "a", encoding="utf-8") as record:
        for one in judge(command, status, lines):
            record.write(json.dumps(one, sort_keys=True) + "\n")
    return 0


def read_record(path):
    """The sets a record holds, in the order they ran."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def summary_lines(sets):
    """The summary: the count, then one line a red set with its first error line."""
    red = [s for s in sets if s["red"]]
    head = f"{len(sets)} feature sets built, {len(red)} red"
    return [head] + [f"- `{s['set']}`: {s['error'] or 'no error line'}" for s in red]


def verdict_command(args):
    """Name every red set in the summary and the log; exit 1 when one was red or none ran."""
    sets = read_record(args.record)
    lines = summary_lines(sets) if sets else [f"no feature set ran: {args.record} is empty"]
    print("\n".join(lines))
    for s in sets:
        if s["red"]:
            print(f"::error::red: {s['set']}: {s['error'] or 'no error line'}")
    summary = args.summary or os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write("\n".join(lines) + "\n")
    return 1 if not sets or any(s["red"] for s in sets) else 0


CLIPPY_STEP = "      - name: Clippy\n"
LOOP = "for slice in "


def clippy_slices(workflow):
    """The words of the Clippy step's `for slice in ...; do` loop, quotes dropped, in order."""
    head = workflow.replace("\r\n", "\n").split(CLIPPY_STEP, 1)
    if len(head) != 2:
        return []
    step = head[1].split("\n      - ", 1)[0].replace("\\\n", " ")
    for line in step.splitlines():
        line = line.strip()
        if line.startswith(LOOP):
            words = line[len(LOOP):].split("; do", 1)[0]
            return [w.strip('"') for w in words.split()]
    return []


def slices_command(args):
    """Print the Clippy step's slices one a line; exit 1 when none is found."""
    with open(args.workflow, encoding="utf-8") as text:
        found = clippy_slices(text.read())
    if not found:
        print(f"no `{LOOP.strip()}` loop in the Clippy step of {args.workflow}", file=sys.stderr)
        return 1
    print("\n".join(found))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="operation", required=True)
    run = sub.add_parser("run", help="run one command and record its sets")
    run.add_argument("--record", required=True, type=cli_paths.output_text)
    run.add_argument("command", nargs=argparse.REMAINDER)
    verdict = sub.add_parser("verdict", help="name every red set; fail when one was red")
    verdict.add_argument("--record", required=True)
    verdict.add_argument("--summary", type=cli_paths.output_text)
    slices = sub.add_parser("slices", help="print the Clippy step's slices, one a line")
    slices.add_argument("workflow")
    args = parser.parse_args(argv)
    commands = {"run": run_command, "verdict": verdict_command, "slices": slices_command}
    return commands[args.operation](args)


if __name__ == "__main__":
    sys.exit(main())

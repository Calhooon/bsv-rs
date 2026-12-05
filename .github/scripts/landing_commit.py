#!/usr/bin/env python3
"""The landing commit of a pull request queued for `main`.

The merge queue builds each group on a branch `gh-readonly-queue/<base>/pr-<number>-<sha>`:
the base's tip, the pull requests queued ahead, and the pull request the group was built for,
whose commit is the group's head (merge method REBASE, which carries a commit as written). The
queue takes no commit message at the merge, so the message that lands is the one the pull
request's commit already holds. On a `merge_group` event this script reads the event, the group's
head commit and the pull request the group names, and refuses a group whose pull request:

- is not one commit;
- has a head commit whose subject is not the pull request's title;
- has a head commit whose last line is not `TRAILER`;
- has a head commit that is a merge.

On any other event it judges nothing and says so: a pull request's commits are rewritten into
that one commit when it lands, so a pull request is never refused for them.

Usage: landing_commit.py check --event <path> --event-name <name> --repository <owner/name>
Read by `.github/workflows/ci.yml`'s `checks` job; held by `test_landing_commit.py`.
"""

import argparse
import json
import re
import subprocess
import sys

TRAILER = "Co-Authored-By: Claude <noreply@anthropic.com>"

# refs/heads/gh-readonly-queue/<base>/pr-<number>-<40 hex digits>
QUEUE_REF = re.compile(r"^refs/heads/gh-readonly-queue/(?P<base>.+)/pr-(?P<number>[0-9]+)-(?P<sha>[0-9a-f]{40})$")

MEND = (
    "Make the pull request one commit whose subject is its title and whose last line is "
    f"`{TRAILER}` (for example `git reset --soft origin/main`, then `git commit` with that "
    "message), push it, and queue it again."
)


class Refused(Exception):
    """A group this script refuses, or an event it cannot read; the words are the reason."""


def queued_pull_request(head_ref):
    """The number of the pull request a group was built for, read from the group's branch."""
    found = QUEUE_REF.match(head_ref or "")
    if not found:
        raise Refused(f"the group's branch `{head_ref}` is not a branch of the merge queue (refs/heads/gh-readonly-queue/<base>/pr-<number>-<sha>)")
    return int(found.group("number"))


def group_of(event):
    """(head_sha, base_sha, pull request number) of a `merge_group` event's payload."""
    group = event.get("merge_group")
    if not isinstance(group, dict):
        raise Refused("the event carries no `merge_group` object")
    head_sha = group.get("head_sha")
    base_sha = group.get("base_sha")
    for name, value in (("head_sha", head_sha), ("base_sha", base_sha)):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
            raise Refused(f"the event's `merge_group.{name}` is not a commit id: {value!r}")
    return head_sha, base_sha, queued_pull_request(group.get("head_ref"))


def last_line(message):
    """The message's last line that is not blank, as written."""
    lines = [line for line in message.splitlines() if line.strip()]
    return lines[-1] if lines else ""


def refusals(title, commits, message, parents):
    """Why a group's pull request does not carry its landing message: an empty list when it does.

    `title` the pull request's title, `commits` its number of commits, `message` the group's
    head commit's whole message, `parents` that commit's number of parents."""
    out = []
    if commits != 1:
        out.append(f"the pull request holds {commits} commits, not one")
    subject = message.split("\n", 1)[0]
    if subject != title:
        out.append(f"its commit's subject `{subject}` is not its title `{title}`")
    if last_line(message) != TRAILER:
        out.append(f"its commit's last line `{last_line(message)}` is not `{TRAILER}`")
    if parents != 1:
        out.append(f"the group's head commit has {parents} parents, not one: the queue's merge method is not REBASE")
    return out


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout


def gh_pull(repository, number):
    """(title, commits) of a pull request, read through `gh api` (a GET)."""
    done = subprocess.run(["gh", "api", f"repos/{repository}/pulls/{number}", "--jq", "{title, commits}"],
                          capture_output=True, text=True, check=False, timeout=60)
    if done.returncode != 0:
        raise Refused(f"pull request #{number} could not be read: {done.stderr.strip()}")
    pull = json.loads(done.stdout)
    return pull["title"], pull["commits"]


def judge(event_name, event, repository, read_pull=gh_pull, read_git=git):
    """The words of a judgement: (passed, lines)."""
    if event_name != "merge_group":
        return True, [f"a {event_name} run: no group to judge; the landing writes the pull request's one commit"]
    head_sha, base_sha, number = group_of(event)
    title, commits = read_pull(repository, number)
    message = read_git("log", "-1", "--format=%B", head_sha)
    parents = len(read_git("rev-list", "--parents", "-n", "1", head_sha).split()) - 1
    found = refusals(title, commits, message.rstrip("\n"), parents)
    if not found:
        return True, [f"pull request #{number} is one commit carrying its landing message (group {head_sha[:12]} on {base_sha[:12]})"]
    return False, [f"pull request #{number} (group {head_sha[:12]} on {base_sha[:12]}): {reason}" for reason in found] + [MEND]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check")
    check.add_argument("--event", required=True)
    check.add_argument("--event-name", required=True)
    check.add_argument("--repository", required=True)
    args = parser.parse_args(argv)
    with open(args.event, encoding="utf-8") as handle:
        event = json.load(handle)
    try:
        passed, lines = judge(args.event_name, event, args.repository)
    except Refused as error:
        print(f"::error::landing commit: {error}")
        return 1
    for line in lines:
        print(line if passed else f"::error::{line}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())

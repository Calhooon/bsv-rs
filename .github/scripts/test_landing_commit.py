"""Tests of landing_commit.py, the landing message of a pull request queued for `main`.

The payload is the `action` and `merge_group` members of the example GitHub publishes for the
`merge_group` webhook's `checks_requested` action (octokit/webhooks,
`payload-examples/api.github.com/merge_group/checks_requested.payload.json`), copied whole into
`fixtures/landing_commit/merge_group_checks_requested.json`; the other members of that example
(the repository, the organization, the sender, the installation) are left out, as no line here
reads them.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import landing_commit as lc  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(HERE, "fixtures", "landing_commit", "merge_group_checks_requested.json")
TITLE = "ci: the merge queue's group runs the six checks ci.yml reports"
MESSAGE = f"{TITLE}\n\nWhat changed and why.\n\n{lc.TRAILER}"


def payload():
    with open(FIXTURE, encoding="utf-8") as handle:
        return json.load(handle)


class ThePayload(unittest.TestCase):
    def test_the_documented_example_names_its_group_and_pull_request(self):
        head, base, number = lc.group_of(payload())
        self.assertEqual(head, "2ffea6db159f6b6c47a24e778fb9ef40cf6b1c7d")
        self.assertEqual(base, "380387fbc80638b734a49e1be1c4dfec1c01b33c")
        self.assertEqual(number, 104)

    def test_the_base_is_named_as_a_ref_no_step_reads(self):
        # the event names its base branch as a ref; no step reads it (semver, the ratchet and the secrets scan read `merge_group.base_sha`)
        self.assertEqual(payload()["merge_group"]["base_ref"], "refs/heads/main")

    def test_a_branch_outside_the_queue_is_refused(self):
        for ref in ("refs/heads/main", "refs/heads/gh-readonly-queue/main/pr-x-" + "a" * 40,
                    "refs/heads/gh-readonly-queue/main/pr-7-" + "a" * 39, "", None):
            with self.assertRaises(lc.Refused):
                lc.queued_pull_request(ref)

    def test_a_payload_without_a_group_or_with_a_bad_sha_is_refused(self):
        with self.assertRaises(lc.Refused):
            lc.group_of({"action": "checks_requested"})
        bad = payload()
        bad["merge_group"]["base_sha"] = "main"
        with self.assertRaises(lc.Refused):
            lc.group_of(bad)


class TheRefusals(unittest.TestCase):
    def test_one_commit_with_its_title_and_the_trailer_passes(self):
        self.assertEqual(lc.refusals(TITLE, 1, MESSAGE, 1), [])

    def test_a_trailing_blank_line_after_the_trailer_passes(self):
        self.assertEqual(lc.refusals(TITLE, 1, MESSAGE + "\n\n", 1), [])

    def test_two_commits_are_refused(self):
        self.assertEqual(len(lc.refusals(TITLE, 2, MESSAGE, 1)), 1)

    def test_a_subject_other_than_the_title_is_refused(self):
        found = lc.refusals(TITLE + ".", 1, MESSAGE, 1)
        self.assertEqual(len(found), 1)
        self.assertIn("is not its title", found[0])

    def test_a_missing_or_moved_trailer_is_refused(self):
        for message in (f"{TITLE}\n\nWhat changed.", f"{TITLE}\n\n{lc.TRAILER}\n\nA line after it."):
            found = lc.refusals(TITLE, 1, message, 1)
            self.assertEqual(len(found), 1, message)
            self.assertIn("last line", found[0])

    def test_a_merge_at_the_groups_head_is_refused(self):
        self.assertIn("REBASE", lc.refusals(TITLE, 1, MESSAGE, 2)[0])


class TheJudgement(unittest.TestCase):
    def judge(self, event_name, event, title=TITLE, commits=1, message=MESSAGE, parents=1):
        asked = []

        def read_pull(repository, number):
            asked.append((repository, number))
            return title, commits

        def read_git(*args):
            if args[0] == "log":
                return message + "\n"
            return " ".join(["c" * 40] * (parents + 1)) + "\n"

        return lc.judge(event_name, event, "Calhooon/bsv-rs", read_pull, read_git), asked

    def test_a_pull_requests_event_is_not_judged(self):
        (passed, lines), asked = self.judge("pull_request", {"pull_request": {"number": 9}}, commits=3)
        self.assertTrue(passed)
        self.assertEqual(asked, [])
        self.assertIn("no group to judge", lines[0])

    def test_a_push_is_not_judged(self):
        (passed, _), asked = self.judge("push", {"before": "0" * 40})
        self.assertTrue(passed)
        self.assertEqual(asked, [])

    def test_the_example_group_reads_the_pull_request_it_names(self):
        (passed, lines), asked = self.judge("merge_group", payload())
        self.assertTrue(passed, lines)
        self.assertEqual(asked, [("Calhooon/bsv-rs", 104)])

    def test_a_refused_group_says_what_to_do(self):
        (passed, lines), _ = self.judge("merge_group", payload(), commits=2, message="wip")
        self.assertFalse(passed)
        self.assertEqual(lines[-1], lc.MEND)
        self.assertTrue(all(line.startswith("pull request #104") for line in lines[:-1]))


class TheCommand(unittest.TestCase):
    """The script run as ci.yml runs it, on a repository built here."""

    def run_git(self, cwd, *args):
        return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()

    def test_the_command_judges_a_real_commit_and_refuses_a_plain_one(self):
        with tempfile.TemporaryDirectory() as repo:
            self.run_git(repo, "init", "-q")
            self.run_git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                         "commit", "-q", "--allow-empty", "-m", "base")
            base = self.run_git(repo, "rev-parse", "HEAD")
            self.run_git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                         "commit", "-q", "--allow-empty", "-m", MESSAGE)
            head = self.run_git(repo, "rev-parse", "HEAD")
            event = payload()
            event["merge_group"].update(head_sha=head, base_sha=base)
            path = os.path.join(repo, "event.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(event, handle)
            cwd = os.getcwd()
            os.chdir(repo)
            try:
                for title, expected in ((TITLE, True), ("another title", False)):
                    passed, _ = lc.judge("merge_group", event, "o/r", lambda _r, _n, t=title: (t, 1))
                    self.assertEqual(passed, expected, title)
                # the command itself on a pull request's event: nothing judged, status 0
                self.assertEqual(lc.main(["check", "--event", path, "--event-name", "pull_request",
                                          "--repository", "o/r"]), 0)
            finally:
                os.chdir(cwd)


if __name__ == "__main__":
    unittest.main()

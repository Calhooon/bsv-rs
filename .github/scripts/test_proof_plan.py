"""Which proofs the `proof` job runs: the labels choose, the body declares."""

import contextlib
import io
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import proof_plan  # noqa: E402

BODY = """What this does.

Proof-lints: uninlined_format_args, clippy::if_not_else
Proof-mutant-kinds: delete-not
"""


class Plan(unittest.TestCase):
    def test_no_label_runs_nothing(self):
        self.assertEqual(
            proof_plan.plan("bench,docs", BODY),
            {"lint": "false", "cut": "false", "lints": "uninlined_format_args,clippy::if_not_else", "kinds": "delete-not"},
        )

    def test_the_lint_label_reads_the_declared_lints_and_kinds(self):
        chosen = proof_plan.plan("lint", BODY)
        self.assertEqual((chosen["lint"], chosen["cut"]), ("true", "false"))
        self.assertEqual(chosen["kinds"], "delete-not")

    def test_the_cut_label_adds_the_cut_kinds(self):
        chosen = proof_plan.plan("cut", "")
        self.assertEqual((chosen["cut"], chosen["kinds"]), ("true", "moved-to-helper,new-function"))

    def test_the_cut_label_runs_the_listing_check_and_the_extraction_check(self):
        out = os.path.join(os.environ.get("TMPDIR", "."), f"proof-plan-{os.getpid()}.txt")
        printed = io.StringIO()
        old = {key: os.environ.get(key) for key in ("LABELS", "BODY")}
        os.environ["LABELS"] = "cut"
        os.environ["BODY"] = ""
        try:
            with contextlib.redirect_stdout(printed):
                self.assertEqual(proof_plan.main([out]), 0)
        finally:
            for key, value in old.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
            os.remove(out)
        self.assertIn("P3 (kinds: moved-to-helper,new-function)", printed.getvalue())
        self.assertIn("the extraction check", printed.getvalue())
        self.assertNotIn("no extraction check", printed.getvalue())
        self.assertNotIn("C1", printed.getvalue())

    def test_a_lint_label_without_declared_lints_is_refused(self):
        with self.assertRaises(ValueError):
            proof_plan.plan("lint", "Proof-mutant-kinds: delete-not")

    def test_a_declaration_that_is_not_a_name_is_refused(self):
        with self.assertRaises(ValueError):
            proof_plan.plan("lint", "Proof-lints: x; rm -rf ~")


WORKFLOW = os.path.join(os.path.dirname(__file__), "..", "workflows", "proof.yml")
SERVED = "(github.event.action != 'labeled' && github.event.action != 'unlabeled') || github.event.label.name == 'lint' || github.event.label.name == 'cut'"


def evaluate(condition, action, label):
    """The job's condition as the platform reads it, for one event: its two names replaced by
    their values, then read as the boolean it is (the operators `&&`, `||`, `==`, `!=`; the
    platform compares strings without case, so the values and the literals are lower case)."""
    text = (condition.lower().replace("github.event.action", repr(action.lower()))
            .replace("github.event.label.name", repr((label or "").lower()))
            .replace("&&", " and ").replace("||", " or "))
    if re.search(r"[A-Za-z_][\w.]*\.[A-Za-z_]", text.replace("' and '", "")):
        raise AssertionError(f"a name the test does not give: {text}")
    return eval(text, {"__builtins__": {}})  # noqa: S307 (the workflow's own text, checked above)


class TheWorkflowsEvents(unittest.TestCase):
    """`proof.yml` starts its job for an event a proof serves and for no other: an opened,
    synchronized or reopened pull request, and a label added or removed only when it is one
    `plan` reads (`lint`, `cut`). Every other label's run starts no runner and sits in a
    concurrency group of its own, so it never cancels a proof in progress."""

    def text(self):
        with open(WORKFLOW, encoding="utf-8") as handle:
            return handle.read()

    def condition(self):
        job = self.text().split("\n  proof:\n", 1)[1].split("\n    steps:\n", 1)[0]
        found = re.findall(r"^    if: (.*)$", job, re.MULTILINE)
        self.assertEqual(len(found), 1, "the proof job carries one condition")
        return found[0]

    def test_the_job_runs_for_the_events_a_proof_serves_and_no_other(self):
        condition = self.condition()
        for action in ("opened", "synchronize", "reopened"):
            self.assertTrue(evaluate(condition, action, None), action)
        for label in ("lint", "cut", "full-suite", "api-break", ""):
            served = any(proof_plan.plan(label, "Proof-lints: a")[k] == "true"
                         for k in ("lint", "cut"))
            for action in ("labeled", "unlabeled"):
                with self.subTest(action=action, label=label):
                    self.assertEqual(evaluate(condition, action, label), served)

    def test_a_run_that_serves_no_proof_cancels_none(self):
        group = re.search(r"^  group: (.*)$", self.text(), re.MULTILINE).group(1)
        # a proof's run: `proof-<number>`, as before; any other: `proof-label-<run id>`, its own
        self.assertEqual(group, "proof-${{ (" + self.condition() + ") && "
                         "github.event.pull_request.number || format('label-{0}', "
                         "github.run_id) }}")
        self.assertEqual(self.condition(), SERVED)


if __name__ == "__main__":
    unittest.main()

"""Which proofs the `proof` job runs: the labels choose, the body declares."""

import contextlib
import io
import os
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


if __name__ == "__main__":
    unittest.main()

"""Tests of feature_sets.py: every feature set a step builds, each red one named (#1183).

The commands run are real processes (`sh -c`), each writing what a red or green `cargo check`
writes; the `cargo hack` output is the tool's own, version 0.6.45 with `--keep-going`, over a
crate of three features two of which do not build (one set red twice over), its lines kept as
the tool wrote them but the path of `cargo`.
"""

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import feature_sets as fs  # noqa: E402

HACK = """\
info: running `cargo check --all-features` on planted (1/5)
    Checking planted v0.1.0
error: planted break b
error[E0308]: mismatched types
error: could not compile `planted` (lib) due to 2 previous errors
error: process didn't exit successfully: `cargo check --manifest-path Cargo.toml --all-features` (exit status: 101)
info: running `cargo check --no-default-features` on planted (2/5)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.05s
info: running `cargo check --no-default-features --features a` on planted (3/5)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.05s
info: running `cargo check --no-default-features --features b` on planted (4/5)
error: planted break b
error: could not compile `planted` (lib) due to 1 previous error
error: process didn't exit successfully: `cargo check --manifest-path Cargo.toml --no-default-features --features b` (exit status: 101)
info: running `cargo check --no-default-features --features c` on planted (5/5)
error[E0308]: mismatched types
error: could not compile `planted` (lib) due to 1 previous error
error: process didn't exit successfully: `cargo check --manifest-path Cargo.toml --no-default-features --features c` (exit status: 101)
error: failed to run 3 commands

failed commands:
    planted:
        `cargo check --manifest-path Cargo.toml --all-features`
        `cargo check --manifest-path Cargo.toml --no-default-features --features b`
        `cargo check --manifest-path Cargo.toml --no-default-features --features c`
""".splitlines()


def red_set(error, status=101):
    """A command that writes what a red `cargo check` writes and exits with `status`."""
    return ["sh", "-c", f"echo '    Checking bsv-rs'; echo '\x1b[1m\x1b[91m{error}\x1b[0m'; "
                        f"echo 'error: could not compile'; exit {status}"]


class Steps(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.record = os.path.join(self.dir.name, "record.jsonl")
        self.summary = os.path.join(self.dir.name, "summary.md")

    def tearDown(self):
        self.dir.cleanup()

    def run_set(self, command):
        with redirect_stdout(io.StringIO()):
            return fs.main(["run", "--record", self.record, "--", *command])

    def verdict(self):
        out = io.StringIO()
        with redirect_stdout(out):
            status = fs.main(["verdict", "--record", self.record, "--summary", self.summary])
        with open(self.summary, encoding="utf-8") as text:
            return status, text.read().splitlines(), out.getvalue()

    def test_a_red_set_does_not_stop_the_step_and_every_red_set_is_named(self):
        ran = os.path.join(self.dir.name, "the second set ran")
        self.assertEqual(self.run_set(red_set("error[E0277]: can't compare `u32` with `u64`")), 0)
        self.assertEqual(self.run_set(["sh", "-c", f"touch '{ran}'"]), 0)
        self.assertEqual(self.run_set(red_set("error: function `secret_url` is never used")), 0)
        self.assertTrue(os.path.exists(ran), "the set after a red one ran")
        status, summary, log = self.verdict()
        self.assertEqual(status, 1)
        self.assertEqual(summary[0], "3 feature sets built, 2 red")
        self.assertEqual(len(summary), 3, summary)
        self.assertIn("error[E0277]: can't compare `u32` with `u64`", summary[1])
        self.assertIn("error: function `secret_url` is never used", summary[2])
        self.assertEqual(log.count("::error::red: "), 2)

    def test_a_green_step_passes_and_says_how_many_sets_it_built(self):
        self.run_set(["true"])
        self.run_set(["sh", "-c", "echo '    Finished'"])
        status, summary, _ = self.verdict()
        self.assertEqual((status, summary), (0, ["2 feature sets built, 0 red"]))

    def test_a_record_no_set_reached_fails(self):
        status, summary, _ = self.verdict()
        self.assertEqual(status, 1)
        self.assertIn("no feature set ran", summary[0])

    def test_a_command_that_cannot_start_is_a_red_set(self):
        self.assertEqual(self.run_set([os.path.join(self.dir.name, "no-such-cargo")]), 0)
        status, summary, _ = self.verdict()
        self.assertEqual(status, 1)
        self.assertIn("no-such-cargo", summary[1])


class CargoHack(unittest.TestCase):
    COMMAND = ["cargo", "hack", "check", "--each-feature", "--keep-going"]

    def test_each_set_the_tool_ran_is_judged_and_each_red_one_named_with_its_first_error(self):
        sets = fs.judge(self.COMMAND, 1, HACK)
        self.assertEqual(len(sets), 5)
        red = [(s["set"], s["error"]) for s in sets if s["red"]]
        self.assertEqual(red, [
            ("cargo check --all-features", "error: planted break b"),
            ("cargo check --no-default-features --features b", "error: planted break b"),
            ("cargo check --no-default-features --features c", "error[E0308]: mismatched types"),
        ])

    def test_a_red_exit_with_no_set_read_red_names_the_command_whole(self):
        lines = [line for line in HACK if fs.PROCESS_FAILED not in line]
        sets = fs.judge(self.COMMAND, 1, lines)
        self.assertTrue(sets[-1]["red"])
        self.assertEqual(sets[-1]["set"], " ".join(self.COMMAND))

    def test_a_count_the_sets_read_do_not_match_names_the_command_whole(self):
        lines = [line.replace("failed to run 3", "failed to run 4") for line in HACK]
        sets = fs.judge(self.COMMAND, 1, lines)
        self.assertEqual(sum(s["red"] for s in sets), 4)
        self.assertIn("the tool counted 4", sets[-1]["error"])

    def test_a_running_line_inside_a_compiler_message_opens_no_set(self):
        lines = ["error[E0425]: running `x` is not a value", "error: could not compile"]
        sets = fs.judge(["cargo", "check"], 101, lines)
        self.assertEqual([(s["set"], s["red"]) for s in sets], [("cargo check", True)])


class ClippySlices(unittest.TestCase):
    """`slices`: the Clippy step's loop, the one list of the slices whose tests ci.yml builds."""

    STEP = (
        "jobs:\n  lint:\n    steps:\n"
        "      - name: Clippy\n        run: |\n"
        "          for slice in primitives \"auth,wasm\" \\\n"
        "                       overlay; do\n"
        "            sets cargo clippy --no-default-features --features \"$slice\"\n"
        "          done\n"
        "      - name: deny\n        run: |\n"
        "          for slice in elsewhere; do\n"
    )

    def test_the_loop_is_read_whole_across_its_continued_lines_and_unquoted(self):
        self.assertEqual(fs.clippy_slices(self.STEP), ["primitives", "auth,wasm", "overlay"])

    def test_a_loop_of_another_step_is_not_read_and_no_loop_reads_empty(self):
        self.assertEqual(fs.clippy_slices(self.STEP.replace("name: Clippy", "name: Other")), [])
        self.assertEqual(fs.clippy_slices(self.STEP.replace("for slice in", "for each in")), [])

    def test_the_trees_clippy_step_lists_every_slice_with_no_wallet_and_the_command_fails_on_none(self):
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        ci = os.path.join(root, ".github", "workflows", "ci.yml")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(fs.main(["slices", ci]), 0)
        listed = out.getvalue().split()
        for slice in ["primitives", "block", "compat", "totp", "script", "transaction"]:
            self.assertIn(slice, listed)
        with tempfile.TemporaryDirectory() as folder:
            empty = os.path.join(folder, "ci.yml")
            with open(empty, "w", encoding="utf-8") as text:
                text.write("jobs: {}\n")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(fs.main(["slices", empty]), 1)


if __name__ == "__main__":
    unittest.main()

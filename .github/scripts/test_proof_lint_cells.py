"""P2, the per-lint cell check, against planted faults and honest slices.

The faults are what a lint slice can do while its total falls: a fix of one lint that raises
another (the `if_not_else` swap that left an `else { if .. }` and so a new
`collapsible_else_if`), a declared lint left half done, a site moved to another file. The
honest slices pass. A lint the ratchet does not count (a restriction lint such as
`indexing_slicing`) is read from a Clippy run's JSON messages, planted here as such a run
writes them.
"""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import proof_lint_cells as p2  # noqa: E402


def site(lint, path, line=1):
    return {"lint": lint, "file": path, "line": line, "column": 1, "message": "m"}


BASE = [
    site("clippy::if_not_else", "src/script/spend/flow.rs", 10),
    site("clippy::if_not_else", "src/script/spend/flow.rs", 40),
    site("clippy::uninlined_format_args", "src/error.rs", 5),
    site("clippy::must_use_candidate", "src/script/chunk.rs", 7),
    site("clippy::missing_errors_doc", "src/wallet/client.rs", 3),
    site("clippy::missing_errors_doc", "src/wallet/client.rs", 30),
]


def cells(sites):
    with tempfile.TemporaryDirectory() as folder:
        with open(os.path.join(folder, "pedantic_allowed.json"), "w", encoding="utf-8") as h:
            json.dump(sites, h)
        return p2.read_cells(folder)


def judge(head, declared, files=None):
    return p2.judge(cells(BASE), cells(head), declared, files)[0]


def message(code, path, line, primary=True, level="warning", target="bsv_rs", kind="lib"):
    """One line of `cargo clippy --message-format=json`: a diagnostic at one span."""
    return json.dumps(
        {
            "reason": "compiler-message",
            "target": {"name": target, "kind": [kind]},
            "message": {
                "code": {"code": code},
                "level": level,
                "message": "indexing may panic",
                "spans": [
                    {"file_name": path, "line_start": line, "column_start": 5, "is_primary": primary}
                ],
            },
        }
    )


INDEXING = "clippy::indexing_slicing"
RUN_BASE = [
    json.dumps({"reason": "compiler-artifact", "target": {"name": "serde", "kind": ["lib"]}}),
    message(INDEXING, "src/transaction/beef.rs", 254),
    message(INDEXING, "src/transaction/beef.rs", 254),  # the same site twice: one site
    message(INDEXING, "src/transaction/beef.rs", 300),
    message(INDEXING, "src/transaction/merkle_path.rs", 120),
    message(INDEXING, "src/wallet/collation.rs", 60),
    message(INDEXING, "/cargo/registry/dep/src/lib.rs", 1, target="dep"),  # a dependency's
    message("clippy::needless_range_loop", "src/wallet/collation.rs", 70),  # not declared
    json.dumps({"reason": "build-finished", "success": True}),
]


def p2_run(head_run, declared, base_run=RUN_BASE, files=None):
    """`main` on the pedantic BASE as both details trees and two planted Clippy runs: its exit
    and its output."""
    with tempfile.TemporaryDirectory() as folder:
        trees = []
        for name in ("base", "head"):
            os.mkdir(os.path.join(folder, name))
            with open(os.path.join(folder, name, "pedantic_allowed.json"), "w", encoding="utf-8") as h:
                json.dump(BASE, h)
            trees.append(os.path.join(folder, name))
        runs = []
        for name, lines in (("base.json", base_run), ("head.json", head_run)):
            with open(os.path.join(folder, name), "w", encoding="utf-8") as h:
                h.write("\n".join(lines) + "\n")
            runs.append(os.path.join(folder, name))
        argv = [*trees, "--declare", ",".join(declared), "--clippy", *runs]
        if files is not None:
            argv += ["--files", *files]
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
            code = p2.main(argv)
        return code, out.getvalue()


class PlantedFaults(unittest.TestCase):
    def test_a_fix_that_raises_another_lint_is_refused(self):
        head = [s for s in BASE if s["lint"] != "clippy::if_not_else"]
        head.append(site("clippy::collapsible_else_if", "src/script/spend/flow.rs", 12))
        refusals = judge(head, ["if_not_else"])
        self.assertEqual(len(refusals), 1, refusals)
        self.assertIn("clippy::collapsible_else_if rose in src/script/spend/flow.rs", refusals[0])
        self.assertIn("a lint the base does not have", refusals[0])

    def test_a_declared_lint_left_half_done_is_refused(self):
        head = [s for s in BASE if s["line"] != 10]
        refusals = judge(head, ["clippy::if_not_else"])
        self.assertEqual(
            refusals,
            ["declared clippy::if_not_else still has 1 site(s) in src/script/spend/flow.rs (base 2)"],
        )

    def test_a_site_moved_to_another_file_is_refused_though_the_total_is_equal(self):
        head = [s for s in BASE if s["line"] != 30]
        head.append(site("clippy::missing_errors_doc", "src/wallet/proto.rs", 3))
        self.assertEqual(len(head), len(BASE))
        refusals = judge(head, [])
        self.assertEqual(
            refusals, ["clippy::missing_errors_doc rose in src/wallet/proto.rs: 0 -> 1"]
        )

    def test_a_declared_lint_with_no_site_at_the_base_is_refused(self):
        refusals = judge(BASE, ["clippy::uninlined_format_arg"])
        self.assertEqual(
            refusals, ["declared clippy::uninlined_format_arg has no site at the base: nothing to prove"]
        )

    def test_a_declared_restriction_lint_that_keeps_a_site_in_a_file_is_refused(self):
        head = [line for line in RUN_BASE if '"line_start": 254' not in line and '"line_start": 120' not in line]
        code, out = p2_run(head, ["indexing_slicing"])
        self.assertEqual(code, 1, out)
        self.assertIn(
            "P2 REFUSED: declared clippy::indexing_slicing still has 1 site(s) in "
            "src/transaction/beef.rs (base 2)",
            out,
        )
        self.assertIn(
            "P2 REFUSED: declared clippy::indexing_slicing still has 1 site(s) in "
            "src/wallet/collation.rs (base 1)",
            out,
        )
        self.assertNotIn("merkle_path", out)
        self.assertNotIn("/cargo/registry", out)

    def test_a_restriction_lint_declared_without_its_clippy_run_is_refused(self):
        refusals = judge(BASE, ["indexing_slicing"])
        self.assertEqual(
            refusals, ["declared clippy::indexing_slicing has no site at the base: nothing to prove"]
        )

    def test_a_group_slice_that_raises_a_site_outside_its_files_is_refused(self):
        # the slice clears its own file, and one more site appears in a file it does not name
        head = [line for line in RUN_BASE if '"src/transaction/beef.rs"' not in line]
        head.append(message(INDEXING, "src/transaction/merkle_path.rs", 140))
        code, out = p2_run(head, ["indexing_slicing"], files=["src/transaction/beef.rs"])
        self.assertEqual(code, 1, out)
        self.assertIn(
            "P2 REFUSED: clippy::indexing_slicing rose in src/transaction/merkle_path.rs: 1 -> 2", out
        )
        self.assertNotIn("still has", out)

    def test_a_declared_lint_left_in_a_file_the_change_touches_is_refused_by_name(self):
        head = [s for s in BASE if s["line"] != 10]
        refusals = judge(head, ["if_not_else"], files={"src/script/spend/flow.rs", "src/error.rs"})
        self.assertEqual(
            refusals,
            ["declared clippy::if_not_else still has 1 site(s) in src/script/spend/flow.rs (base 2)"],
        )

    def test_a_clippy_run_that_is_not_json_cannot_be_read(self):
        code, out = p2_run(["not json"], ["indexing_slicing"])
        self.assertEqual(code, 2, out)
        self.assertIn("P2: cannot read:", out)


class HonestSlices(unittest.TestCase):
    def test_a_declared_lint_reaching_zero_passes(self):
        head = [s for s in BASE if s["lint"] != "clippy::uninlined_format_args"]
        self.assertEqual(judge(head, ["uninlined_format_args"]), [])

    def test_another_lint_falling_as_a_side_effect_passes(self):
        # the measured case: `map_unwrap_or` rewrote `to_asm` and its must-use site went
        head = [
            s
            for s in BASE
            if s["lint"] not in ("clippy::if_not_else", "clippy::must_use_candidate")
        ]
        self.assertEqual(judge(head, ["if_not_else"]), [])

    def test_a_site_moving_lines_inside_its_file_passes(self):
        head = [dict(s, line=s["line"] + 100) for s in BASE]
        self.assertEqual(judge(head, []), [])

    def test_a_declared_restriction_lint_reaching_zero_passes(self):
        # every site rewritten or kept by an allowance, which the run then does not report
        head = [line for line in RUN_BASE if INDEXING not in line]
        code, out = p2_run(head, ["indexing_slicing"])
        self.assertEqual(code, 0, out)
        self.assertIn("P2: clippy::indexing_slicing fell by 4", out)
        self.assertIn("P2: PASS", out)

    def test_a_group_slice_that_clears_its_files_passes(self):
        # one module group's slice: its file reaches zero, the other groups' sites stand, reported
        head = [line for line in RUN_BASE if '"src/transaction/beef.rs"' not in line]
        code, out = p2_run(head, ["indexing_slicing"], files=["src/transaction/beef.rs", "CHANGELOG.md"])
        self.assertEqual(code, 0, out)
        self.assertIn("P2: clippy::indexing_slicing fell by 2", out)
        self.assertIn(
            "P2: declared clippy::indexing_slicing keeps 2 site(s) in files the change does not touch",
            out,
        )
        self.assertIn("P2: PASS", out)

    def test_a_pedantic_group_slice_follows_the_same_rule(self):
        head = [s for s in BASE if s["file"] != "src/script/spend/flow.rs"]
        head.append(site("clippy::if_not_else", "src/script/chunk.rs", 9))
        self.assertEqual(judge(head, ["if_not_else"], files={"src/script/spend/flow.rs"}),
                         ["clippy::if_not_else rose in src/script/chunk.rs: 0 -> 1"])
        self.assertEqual(judge(head[:-1], ["missing_errors_doc"], files={"src/script/spend/flow.rs"}), [])

    def test_a_pedantic_lint_is_never_read_from_the_clippy_run(self):
        # the run reports it too; its cells stay the details' alone, so it is not counted twice
        run = RUN_BASE + [message("clippy::if_not_else", "src/script/spend/flow.rs", 10)]
        head = [s for s in BASE if s["lint"] != "clippy::if_not_else"]
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "run.json")
            with open(path, "w", encoding="utf-8") as h:
                h.write("\n".join(run))
            with open(os.path.join(folder, "pedantic_allowed.json"), "w", encoding="utf-8") as h:
                json.dump(BASE, h)
            self.assertEqual(p2.outside(cells(BASE), cells(head), ["if_not_else", "indexing_slicing"]),
                             [INDEXING])
            self.assertEqual(
                p2.read_run(path, {INDEXING}),
                {(INDEXING, "src/transaction/beef.rs"): 2, (INDEXING, "src/transaction/merkle_path.rs"): 1,
                 (INDEXING, "src/wallet/collation.rs"): 1},
            )
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(p2.main([folder, folder, "--declare", "if_not_else,indexing_slicing",
                                          "--outside"]), 0)
            self.assertEqual(out.getvalue(), "clippy::indexing_slicing\n")
            # through the main door: the run's own if_not_else site is not added to the details'
            with contextlib.redirect_stdout(io.StringIO()) as out:
                p2.main([folder, folder, "--declare", "if_not_else,indexing_slicing", "--clippy", path, path])
            self.assertIn(
                "declared clippy::if_not_else still has 2 site(s) in src/script/spend/flow.rs (base 2)",
                out.getvalue(),
            )


class Reading(unittest.TestCase):
    def test_the_census_form_is_read_as_cells(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "clippy-distinct.json")
            with open(path, "w", encoding="utf-8") as h:
                json.dump(
                    [
                        ["clippy::if_not_else", '"src/a.rs":1:2:"m"'],
                        ["clippy::if_not_else", '"src/a.rs":9:2;"src/b.rs":1:1:"m"'],
                    ],
                    h,
                )
            self.assertEqual(p2.read_cells(path), {("clippy::if_not_else", "src/a.rs"): 2})

    def test_a_site_with_no_allowance_is_a_cell_beside_an_allowed_one(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("pedantic_no_allowance.json", "pedantic_allowed.json"):
                with open(os.path.join(folder, name), "w", encoding="utf-8") as h:
                    json.dump([site("clippy::x", "src/a.rs")], h)
            self.assertEqual(p2.read_cells(folder), {("clippy::x", "src/a.rs"): 2})

    def test_an_unreadable_input_exits_2_and_a_refusal_exits_1(self):
        with tempfile.TemporaryDirectory() as folder:
            base, head = os.path.join(folder, "base"), os.path.join(folder, "head")
            os.mkdir(base)
            os.mkdir(head)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(p2.main([base, head]), 2)
            for where, sites in ((base, BASE), (head, BASE + [site("clippy::x", "src/a.rs")])):
                with open(os.path.join(where, "pedantic_allowed.json"), "w", encoding="utf-8") as h:
                    json.dump(sites, h)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(p2.main([base, head]), 1)
            self.assertIn("P2: FAIL", out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(p2.main([base, base]), 0)
            self.assertIn("P2: PASS", out.getvalue())


if __name__ == "__main__":
    unittest.main()

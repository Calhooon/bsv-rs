"""P2, the per-lint cell check, against planted faults and honest slices.

The faults are what a lint slice can do while its total falls: a fix of one lint that raises
another (the `if_not_else` swap that left an `else { if .. }` and so a new
`collapsible_else_if`), a declared lint left half done, a site moved to another file. The
honest slices pass.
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
        with open(os.path.join(folder, "pedantic_warnings.json"), "w", encoding="utf-8") as h:
            json.dump(sites, h)
        return p2.read_cells(folder)


def judge(head, declared):
    return p2.judge(cells(BASE), cells(head), declared)[0]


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

    def test_an_unreadable_input_exits_2_and_a_refusal_exits_1(self):
        with tempfile.TemporaryDirectory() as folder:
            base, head = os.path.join(folder, "base"), os.path.join(folder, "head")
            os.mkdir(base)
            os.mkdir(head)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(p2.main([base, head]), 2)
            for where, sites in ((base, BASE), (head, BASE + [site("clippy::x", "src/a.rs")])):
                with open(os.path.join(where, "pedantic_warnings.json"), "w", encoding="utf-8") as h:
                    json.dump(sites, h)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(p2.main([base, head]), 1)
            self.assertIn("P2: FAIL", out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(p2.main([base, base]), 0)
            self.assertIn("P2: PASS", out.getvalue())


if __name__ == "__main__":
    unittest.main()
